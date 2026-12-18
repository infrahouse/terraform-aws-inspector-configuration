"""
Destroy what a kept run of the finding-shape test left, and check that its Region is empty.
``make test-evidence-destroy`` runs it, in the clone and the virtualenv that ran
``make test-evidence``: the test's roots in test_data, and pytest-infrahouse's ``service_network`` in
the installed package, keep their Terraform state where they are.

It destroys, in this order: ``test_data/ecs-service``, ``test_data/scan-targets``,
``test_data/security-hub`` and ``test_data/inspector-configuration``; the ECS service's task
definitions; and ``service_network``. Then it checks that the Region has Inspector off with every scan
type, and no new Security Hub, ECR repository, ECS cluster, EC2 instance or NAT gateway. It exits with 0
when the Region is empty, and 1 otherwise.
"""

import argparse
import logging
import sys
from typing import Optional, Sequence

from infrahouse_core.logging import setup_logging

from tests.finding_shape import LOG, KeptRun, RegionContents


def main(argv: Optional[Sequence[str]] = None) -> int:
    """
    The command.

    :param argv: The command's arguments, without the program's name. By default, the process's.
    :return: The exit code.
    """
    parser = argparse.ArgumentParser(description=__doc__.strip().splitlines()[0])
    parser.add_argument("--aws-region", required=True, help="The kept run's Region.")
    parser.add_argument(
        "--test-role-arn",
        default=None,
        help="The role the kept run assumed, for the API calls. Terraform reads it from each root.",
    )
    args = parser.parse_args(argv)
    # Outside pytest, tests/conftest.py doesn't set up the logging.
    setup_logging(logging.getLogger("tests"))
    KeptRun(
        KeptRun.assume_role(args.test_role_arn, args.aws_region), args.aws_region
    ).destroy()
    leftovers = RegionContents(
        KeptRun.assume_role(args.test_role_arn, args.aws_region), args.aws_region
    ).leftovers(network=True)
    if leftovers:
        LOG.error("%s still holds: %s", args.aws_region, leftovers)
        return 1
    LOG.info(
        "%s is empty: Inspector is off with every scan type, and there is no new Security Hub, "
        "ECR repository, ECS cluster, EC2 instance or NAT gateway.",
        args.aws_region,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
