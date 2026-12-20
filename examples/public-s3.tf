# Public bucket with no public access block, versioning or encryption.
resource "aws_s3_bucket" "uploads" {
  bucket = "example-public-uploads"
  acl    = "public-read"
}
