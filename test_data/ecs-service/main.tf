# The image the test copied into ECR, running as an Amazon ECS task on AWS Fargate, so that Inspector can map the
# image to a running container: https://docs.aws.amazon.com/inspector/latest/user/scanning-ecr.html

data "aws_subnet" "service" {
  id = var.subnet_ids[0]
}

resource "aws_ecs_cluster" "this" {
  name = var.name

  setting {
    name  = "containerInsights"
    value = "disabled"
  }
}

data "aws_iam_policy_document" "execution_assume" {
  statement {
    effect = "Allow"
    principals {
      type        = "Service"
      identifiers = ["ecs-tasks.amazonaws.com"]
    }
    actions = ["sts:AssumeRole"]
  }
}

# IAM names are global: a prefix keeps a run in one Region from colliding with a kept run in another.
resource "aws_iam_role" "execution" {
  name_prefix        = "${var.name}-"
  assume_role_policy = data.aws_iam_policy_document.execution_assume.json
}

# Lets ECS pull the image from ECR.
resource "aws_iam_role_policy_attachment" "execution" {
  role       = aws_iam_role.execution.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AmazonECSTaskExecutionRolePolicy"
}

# The container only sleeps, so the task writes no logs and has no log configuration.
resource "aws_ecs_task_definition" "this" {
  family                   = var.name
  requires_compatibilities = ["FARGATE"]
  network_mode             = "awsvpc"
  cpu                      = 256
  memory                   = 512
  execution_role_arn       = aws_iam_role.execution.arn

  runtime_platform {
    operating_system_family = "LINUX"
    cpu_architecture        = "X86_64"
  }

  container_definitions = jsonencode(
    [
      {
        name      = var.container_name
        image     = var.image
        essential = true
        # Keeps the container running until the service is deleted.
        command = ["sleep", "infinity"]
      }
    ]
  )
}

# No inbound rule. The task pulls its image from ECR through the subnets' NAT gateway.
resource "aws_security_group" "service" {
  name_prefix = "${var.name}-"
  description = "The finding-shape test's ECS task: outbound only"
  vpc_id      = data.aws_subnet.service.vpc_id
  tags = {
    Name = var.name
  }
}

resource "aws_vpc_security_group_egress_rule" "service" {
  security_group_id = aws_security_group.service.id
  description       = "ECR, through the NAT gateway"
  cidr_ipv4         = "0.0.0.0/0"
  ip_protocol       = "-1"
}

resource "aws_ecs_service" "this" {
  name             = var.name
  cluster          = aws_ecs_cluster.this.id
  task_definition  = aws_ecs_task_definition.this.arn
  desired_count    = 1
  launch_type      = "FARGATE"
  platform_version = "LATEST"
  # The apply returns once the task runs.
  wait_for_steady_state = true
  force_delete          = true

  network_configuration {
    subnets          = var.subnet_ids
    security_groups  = [aws_security_group.service.id]
    assign_public_ip = false
  }

  depends_on = [aws_iam_role_policy_attachment.execution]
}
