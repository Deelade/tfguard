# Unencrypted storage, a public database and a short KMS deletion window.
resource "aws_ebs_volume" "scratch" {
  availability_zone = "us-east-1a"
  size              = 10
  encrypted         = false
}

resource "aws_db_instance" "orders" {
  engine                  = "mysql"
  instance_class          = "db.t3.micro"
  storage_encrypted       = false
  publicly_accessible     = true
  backup_retention_period = 0
}

resource "aws_kms_key" "temp" {
  description             = "Short-lived key"
  deletion_window_in_days = 3
}
