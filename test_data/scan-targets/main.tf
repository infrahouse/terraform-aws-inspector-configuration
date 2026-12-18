# What the finding-shape test makes Inspector scan, other than the ECS service: an EC2 instance that Systems
# Manager manages, from an Amazon Linux 2023 AMI pinned by ID, and the ECR repository the test copies its image into.

data "aws_subnet" "instance" {
  id = var.subnet_id
}

data "aws_iam_policy_document" "instance_assume" {
  statement {
    effect = "Allow"
    principals {
      type        = "Service"
      identifiers = ["ec2.amazonaws.com"]
    }
    actions = ["sts:AssumeRole"]
  }
}

# IAM names are global: a prefix keeps a run in one Region from colliding with a kept run in another.
resource "aws_iam_role" "instance" {
  name_prefix        = "${var.name}-"
  assume_role_policy = data.aws_iam_policy_document.instance_assume.json
}

# What Systems Manager needs to manage the instance, so that Inspector scans it with the SSM agent:
# https://docs.aws.amazon.com/inspector/latest/user/scanning-ec2.html
resource "aws_iam_role_policy_attachment" "instance_ssm" {
  role       = aws_iam_role.instance.name
  policy_arn = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"
}

resource "aws_iam_instance_profile" "instance" {
  name_prefix = "${var.name}-"
  role        = aws_iam_role.instance.name
}

# No inbound rule. The instance reaches Systems Manager through the subnet's NAT gateway.
resource "aws_security_group" "instance" {
  name_prefix = "${var.name}-"
  description = "The finding-shape test's instance: outbound only"
  vpc_id      = data.aws_subnet.instance.vpc_id
  tags = {
    Name = var.name
  }
}

resource "aws_vpc_security_group_egress_rule" "instance" {
  security_group_id = aws_security_group.instance.id
  description       = "Systems Manager's endpoints, through the NAT gateway"
  cidr_ipv4         = "0.0.0.0/0"
  ip_protocol       = "-1"
}

resource "aws_instance" "this" {
  ami                    = lookup(var.ami_ids, var.region, null)
  instance_type          = var.instance_type
  subnet_id              = var.subnet_id
  vpc_security_group_ids = [aws_security_group.instance.id]
  iam_instance_profile   = aws_iam_instance_profile.instance.name

  metadata_options {
    http_tokens = "required"
  }

  root_block_device {
    encrypted = true
  }

  tags = {
    Name = var.name
  }

  lifecycle {
    precondition {
      condition     = contains(keys(var.ami_ids), var.region)
      error_message = "ami_ids has no AMI for ${var.region}. Add the ID of the same Amazon Linux 2023 AMI there."
    }
  }

  depends_on = [aws_iam_role_policy_attachment.instance_ssm]
}

# force_delete: the destroy deletes the repository with the image the test pushed into it.
resource "aws_ecr_repository" "this" {
  name                 = var.repository_name
  force_delete         = true
  image_tag_mutability = "IMMUTABLE"

  encryption_configuration {
    encryption_type = "AES256"
  }
}
