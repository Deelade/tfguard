"""Tests for the HCL tokenizer, parser and attribute helpers."""

import unittest

from tfguard.hcl import (
    attr_bool,
    attr_number,
    attr_string,
    attr_string_list,
    literal_string,
    parse_hcl,
    tokenize,
)
from tfguard.models import TfError


def attr_of(text, name):
    blocks = parse_hcl(text, "t.tf")
    for block in blocks:
        for child in block.blocks:
            if name in child.attributes:
                return child.attributes[name]
        if name in block.attributes:
            return block.attributes[name]
    raise AssertionError(f"attribute {name!r} not found")


class TokenizerTests(unittest.TestCase):
    def test_line_numbers_increase_on_newlines(self):
        toks = tokenize("a = 1\nb = 2\n", "t.tf")
        self.assertEqual([(t.value, t.line) for t in toks if t.kind == "IDENT"], [("a", 1), ("b", 2)])

    def test_hash_comment_is_skipped(self):
        toks = tokenize("# note\nx = 1\n", "t.tf")
        self.assertEqual([t.value for t in toks if t.kind == "IDENT"], ["x"])

    def test_slash_comment_is_skipped(self):
        toks = tokenize("// note\nx = 1\n", "t.tf")
        self.assertEqual([t.value for t in toks if t.kind == "IDENT"], ["x"])

    def test_block_comment_spans_lines(self):
        toks = tokenize("/* one\ntwo\nthree */\nx = 1", "t.tf")
        idents = [t for t in toks if t.kind == "IDENT"]
        self.assertEqual([(t.value, t.line) for t in idents], [("x", 4)])

    def test_hash_inside_string_is_kept(self):
        attr = attr_of('resource "a" "b" {\n  value = "# not a comment"\n}\n', "value")
        self.assertEqual(attr_string(attr), "# not a comment")

    def test_double_slash_inside_string_is_kept(self):
        attr = attr_of('resource "a" "b" {\n  url = "https://x.test//y"\n}\n', "url")
        self.assertEqual(attr_string(attr), "https://x.test//y")

    def test_string_escapes_are_decoded(self):
        attr = attr_of('resource "a" "b" {\n  value = "say \\"hi\\"\\n"\n}\n', "value")
        self.assertEqual(attr_string(attr), 'say "hi"\n')

    def test_string_backslash_escape(self):
        attr = attr_of('resource "a" "b" {\n  value = "c:\\\\tmp"\n}\n', "value")
        self.assertEqual(attr_string(attr), "c:\\tmp")

    def test_numbers_int_and_float(self):
        toks = tokenize("a = 10\nb = 2.5\n", "t.tf")
        self.assertEqual([t.value for t in toks if t.kind == "NUMBER"], ["10", "2.5"])

    def test_identifier_with_hyphen(self):
        toks = tokenize("x = foo-bar\n", "t.tf")
        self.assertIn("foo-bar", [t.value for t in toks if t.kind == "IDENT"])

    def test_symbols_are_tokenized(self):
        toks = tokenize("a = [1, 2]\n", "t.tf")
        symbols = [t.value for t in toks if t.kind == "SYMBOL"]
        self.assertEqual(symbols, ["=", "[", ",", "]"])

    def test_unterminated_string_raises(self):
        with self.assertRaises(TfError) as ctx:
            tokenize('a = "oops', "t.tf")
        self.assertIn("t.tf:1: unterminated string", str(ctx.exception))

    def test_unterminated_string_after_escape_raises(self):
        with self.assertRaises(TfError) as ctx:
            tokenize('a = "oops\\', "t.tf")
        self.assertIn("unterminated string", str(ctx.exception))

    def test_unterminated_block_comment_raises(self):
        with self.assertRaises(TfError) as ctx:
            tokenize("x = 1 /* never closed\n", "t.tf")
        self.assertIn("t.tf:1: unterminated block comment", str(ctx.exception))

    def test_unterminated_heredoc_raises(self):
        with self.assertRaises(TfError) as ctx:
            tokenize("x = <<EOF\nbody\n", "t.tf")
        self.assertIn("t.tf:1: unterminated heredoc EOF", str(ctx.exception))

    def test_invalid_heredoc_marker_raises(self):
        with self.assertRaises(TfError) as ctx:
            tokenize("x = <<\nEOF\n", "t.tf")
        self.assertIn("invalid heredoc marker", str(ctx.exception))

    def test_heredoc_marker_must_end_line(self):
        with self.assertRaises(TfError) as ctx:
            tokenize("x = <<EOF extra\nEOF\n", "t.tf")
        self.assertIn("heredoc marker must end the line", str(ctx.exception))

    def test_plain_heredoc_body(self):
        attr = attr_of("resource \"a\" \"b\" {\n  policy = <<EOF\nline1\nline2\nEOF\n}\n", "policy")
        self.assertEqual(attr_string(attr), "line1\nline2\n")

    def test_indented_heredoc_dedents_body(self):
        text = 'resource "a" "b" {\n  policy = <<-EOF\n    one\n      two\n  EOF\n}\n'
        attr = attr_of(text, "policy")
        self.assertEqual(attr_string(attr), "one\n  two\n")

    def test_heredoc_line_numbers_stay_correct(self):
        text = (
            'resource "a" "b" {\n'
            "  policy = <<EOF\n"
            "line1\n"
            "line2\n"
            "EOF\n"
            "}\n"
            'resource "c" "d" {\n'
            "  x = 1\n"
            "}\n"
        )
        blocks = parse_hcl(text, "t.tf")
        self.assertEqual([b.line for b in blocks], [1, 7])
        self.assertEqual(blocks[1].attributes["x"].line, 8)


class ParserTests(unittest.TestCase):
    def test_simple_resource_block(self):
        text = 'resource "aws_s3_bucket" "logs" {\n  bucket = "my-logs"\n  acl = "private"\n}\n'
        blocks = parse_hcl(text, "t.tf")
        self.assertEqual(len(blocks), 1)
        block = blocks[0]
        self.assertEqual(block.kind, "resource")
        self.assertEqual(block.labels, ("aws_s3_bucket", "logs"))
        self.assertEqual(block.line, 1)
        self.assertEqual(block.attributes["bucket"].line, 2)
        self.assertEqual(attr_string(block.attributes["bucket"]), "my-logs")
        self.assertEqual(block.attributes["acl"].line, 3)

    def test_nested_blocks_three_levels(self):
        text = (
            'resource "aws_s3_bucket" "b" {\n'
            "  server_side_encryption_configuration {\n"
            "    rule {\n"
            "      apply_server_side_encryption_by_default {\n"
            '        sse_algorithm = "AES256"\n'
            "      }\n"
            "    }\n"
            "  }\n"
            "}\n"
        )
        block = parse_hcl(text, "t.tf")[0]
        sse = block.blocks[0]
        self.assertEqual(sse.kind, "server_side_encryption_configuration")
        rule = sse.blocks[0]
        self.assertEqual(rule.kind, "rule")
        default = rule.blocks[0]
        self.assertEqual(default.kind, "apply_server_side_encryption_by_default")
        self.assertEqual(attr_string(default.attributes["sse_algorithm"]), "AES256")
        self.assertEqual(default.line, 4)

    def test_multiple_top_level_blocks(self):
        text = 'variable "x" {\n}\nresource "aws_kms_key" "k" {\n}\n'
        blocks = parse_hcl(text, "t.tf")
        self.assertEqual([b.kind for b in blocks], ["variable", "resource"])
        self.assertEqual(blocks[0].labels, ("x",))
        self.assertEqual(blocks[1].labels, ("aws_kms_key", "k"))

    def test_zero_label_block(self):
        blocks = parse_hcl("terraform {\n  required_version = \">= 1.5.0\"\n}\n", "t.tf")
        self.assertEqual(blocks[0].kind, "terraform")
        self.assertEqual(blocks[0].labels, ())

    def test_one_line_block(self):
        blocks = parse_hcl('resource "aws_ebs_volume" "v" { encrypted = true }\n', "t.tf")
        self.assertEqual(blocks[0].attributes["encrypted"].line, 1)
        self.assertIs(attr_bool(blocks[0].attributes["encrypted"]), True)

    def test_trailing_comment_after_attribute(self):
        text = 'resource "aws_s3_bucket" "b" {\n  acl = "private" # keep private\n}\n'
        attr = parse_hcl(text, "t.tf")[0].attributes["acl"]
        self.assertEqual(attr_string(attr), "private")

    def test_top_level_attribute_is_ignored(self):
        self.assertEqual(parse_hcl("region = \"us-east-1\"\n", "t.tf"), ())

    def test_comment_only_file(self):
        self.assertEqual(parse_hcl("# just a comment\n// another\n", "t.tf"), ())

    def test_multiline_list_value(self):
        text = 'resource "aws_security_group" "g" {\n  ingress {\n    cidr_blocks = [\n      "0.0.0.0/0",\n      "10.0.0.0/8",\n    ]\n  }\n}\n'
        block = parse_hcl(text, "t.tf")[0]
        attr = block.blocks[0].attributes["cidr_blocks"]
        self.assertEqual(attr_string_list(attr), ["0.0.0.0/0", "10.0.0.0/8"])
        self.assertEqual(attr.line, 3)

    def test_jsonencode_expression_is_one_attribute(self):
        text = (
            'resource "aws_iam_policy" "p" {\n'
            "  name = \"p\"\n"
            "  policy = jsonencode({\n"
            "    Version = \"2012-10-17\"\n"
            "    Statement = [{\n"
            "      Effect = \"Allow\"\n"
            "      Action = \"*\"\n"
            "      Resource = \"*\"\n"
            "    }]\n"
            "  })\n"
            "}\n"
        )
        block = parse_hcl(text, "t.tf")[0]
        self.assertIn("policy", block.attributes)
        raw = block.attributes["policy"].raw
        self.assertIn('Action = "*"', raw)
        self.assertIn('Resource = "*"', raw)
        self.assertEqual(block.attributes["policy"].line, 3)

    def test_nested_map_inside_list_keeps_balance(self):
        text = 'resource "a" "b" {\n  x = [{ y = [1, 2] }, { z = { q = true } }]\n  after = "ok"\n}\n'
        block = parse_hcl(text, "t.tf")[0]
        self.assertEqual(attr_string(block.attributes["after"]), "ok")

    def test_unexpected_closing_brace_at_top_level(self):
        with self.assertRaises(TfError) as ctx:
            parse_hcl("}\n", "t.tf")
        self.assertIn("t.tf:1: unexpected '}'", str(ctx.exception))

    def test_non_identifier_at_start_raises(self):
        with self.assertRaises(TfError) as ctx:
            parse_hcl("= 1\n", "t.tf")
        self.assertIn("expected an identifier", str(ctx.exception))

    def test_unclosed_block_raises(self):
        with self.assertRaises(TfError) as ctx:
            parse_hcl('resource "a" "b" {\n  x = 1\n', "t.tf")
        self.assertIn("t.tf:1: unclosed block; expected '}'", str(ctx.exception))

    def test_missing_attribute_value_raises(self):
        with self.assertRaises(TfError) as ctx:
            parse_hcl('resource "a" "b" {\n  x =\n}\n', "t.tf")
        self.assertIn("missing value for attribute 'x'", str(ctx.exception))

    def test_unexpected_bracket_in_value_raises(self):
        with self.assertRaises(TfError) as ctx:
            parse_hcl('resource "a" "b" {\n  x = ]\n}\n', "t.tf")
        self.assertIn("unexpected ']' in value of 'x'", str(ctx.exception))

    def test_block_header_eof_raises(self):
        with self.assertRaises(TfError) as ctx:
            parse_hcl('resource "a"', "t.tf")
        self.assertIn("unexpected end of line in header of 'resource'", str(ctx.exception))

    def test_block_header_bad_token_raises(self):
        with self.assertRaises(TfError) as ctx:
            parse_hcl('resource "a" ) {}\n', "t.tf")
        self.assertIn("expected '{' or a label after 'resource'", str(ctx.exception))

    def test_unclosed_list_expression_raises(self):
        with self.assertRaises(TfError) as ctx:
            parse_hcl('resource "a" "b" {\n  x = [1, 2\n', "t.tf")
        self.assertIn("unclosed expression for attribute 'x'", str(ctx.exception))

    def test_error_reports_correct_line(self):
        text = 'resource "a" "b" {\n  x = 1\n}\nresource "c" "d" {\n  y = "unterminated\n}\n'
        with self.assertRaises(TfError) as ctx:
            parse_hcl(text, "broken.tf")
        self.assertIn("broken.tf:5: unterminated string", str(ctx.exception))


class AttributeHelperTests(unittest.TestCase):
    def test_attr_string_plain(self):
        self.assertEqual(attr_string(attr_of('resource "a" "b" {\n  s = "text"\n}\n', "s")), "text")

    def test_attr_string_heredoc(self):
        attr = attr_of('resource "a" "b" {\n  s = <<DOC\nbody\nDOC\n}\n', "s")
        self.assertEqual(attr_string(attr), "body\n")

    def test_attr_string_reference_is_none(self):
        self.assertIsNone(attr_string(attr_of('resource "a" "b" {\n  s = var.name\n}\n', "s")))

    def test_attr_string_list_is_none(self):
        self.assertIsNone(attr_string(attr_of('resource "a" "b" {\n  s = ["x"]\n}\n', "s")))

    def test_attr_bool_true_and_false(self):
        self.assertIs(attr_bool(attr_of('resource "a" "b" {\n  f = true\n  g = false\n}\n', "f")), True)
        self.assertIs(attr_bool(attr_of('resource "a" "b" {\n  f = true\n  g = false\n}\n', "g")), False)

    def test_attr_bool_reference_is_none(self):
        self.assertIsNone(attr_bool(attr_of('resource "a" "b" {\n  f = var.flag\n}\n', "f")))

    def test_attr_bool_string_is_none(self):
        self.assertIsNone(attr_bool(attr_of('resource "a" "b" {\n  f = "true"\n}\n', "f")))

    def test_attr_number_int(self):
        self.assertEqual(attr_number(attr_of('resource "a" "b" {\n  n = 22\n}\n', "n")), 22)

    def test_attr_number_float(self):
        self.assertEqual(attr_number(attr_of('resource "a" "b" {\n  n = 3.5\n}\n', "n")), 3.5)

    def test_attr_number_negative(self):
        self.assertEqual(attr_number(attr_of('resource "a" "b" {\n  n = -1\n}\n', "n")), -1)

    def test_attr_number_string_is_none(self):
        self.assertIsNone(attr_number(attr_of('resource "a" "b" {\n  n = "3"\n}\n', "n")))

    def test_attr_number_reference_is_none(self):
        self.assertIsNone(attr_number(attr_of('resource "a" "b" {\n  n = var.n\n}\n', "n")))

    def test_attr_string_list_simple(self):
        attr = attr_of('resource "a" "b" {\n  l = ["a", "b"]\n}\n', "l")
        self.assertEqual(attr_string_list(attr), ["a", "b"])

    def test_attr_string_list_trailing_comma(self):
        attr = attr_of('resource "a" "b" {\n  l = ["a", "b",]\n}\n', "l")
        self.assertEqual(attr_string_list(attr), ["a", "b"])

    def test_attr_string_list_empty(self):
        attr = attr_of('resource "a" "b" {\n  l = []\n}\n', "l")
        self.assertEqual(attr_string_list(attr), [])

    def test_attr_string_list_with_reference_is_none(self):
        attr = attr_of('resource "a" "b" {\n  l = [var.cidr]\n}\n', "l")
        self.assertIsNone(attr_string_list(attr))

    def test_attr_string_list_with_number_is_none(self):
        attr = attr_of('resource "a" "b" {\n  l = [22, 3389]\n}\n', "l")
        self.assertIsNone(attr_string_list(attr))

    def test_attr_string_list_not_a_list_is_none(self):
        attr = attr_of('resource "a" "b" {\n  l = "nope"\n}\n', "l")
        self.assertIsNone(attr_string_list(attr))

    def test_literal_string_matches_string(self):
        attr = attr_of('resource "a" "b" {\n  s = "x"\n}\n', "s")
        self.assertEqual(literal_string(attr), "x")

    def test_literal_string_none_for_reference(self):
        self.assertIsNone(literal_string(attr_of('resource "a" "b" {\n  s = local.x\n}\n', "s")))


if __name__ == "__main__":
    unittest.main()
