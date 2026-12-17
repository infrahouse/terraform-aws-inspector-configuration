"""
Fixtures of the module's test, and its logging.
"""

import logging
from typing import Any, Iterator

import pytest
from infrahouse_core.logging import setup_logging

from tests.helpers import DISABLED, ENABLED, SCAN_TYPES, Inspector

LOG = logging.getLogger(__name__)
TERRAFORM_ROOT_DIR = "test_data"

# The parent of every logger of the tests: CI's log must show the statuses and settings the test reads.
setup_logging(logging.getLogger("tests"))


@pytest.fixture()
def inspector(boto3_session: Any, aws_region: str) -> Inspector:
    """
    Inspector in the test's account and Region, read with the test role's credentials.

    :param boto3_session: pytest-infrahouse's session, which assumes ``--test-role-arn`` and refreshes
        its credentials when they expire.
    :param aws_region: The test's Region.
    :return: Inspector in that Region.
    """
    return Inspector(boto3_session, aws_region)


@pytest.fixture()
def inspector_is_off(inspector: Inspector) -> None:
    """
    Check that Inspector is off in the Region before a test turns it on: it has one state per account
    and Region, so a test that starts with it on would change someone else's.

    :param inspector: Inspector in the test's account and Region.
    """
    not_disabled = inspector.read().not_disabled
    assert not_disabled == {}, (
        f"Inspector isn't off in {inspector.region}: {not_disabled}. Another test may be running in "
        "this account and Region, or an interrupted one left Inspector on. If no test is running, "
        f"turn it off: aws inspector2 disable --region {inspector.region} --resource-types "
        "EC2 ECR LAMBDA LAMBDA_CODE CODE_REPOSITORY"
    )


@pytest.fixture()
def all_scan_types_on(
    inspector: Inspector, inspector_is_off: None, keep_after: bool
) -> Iterator[None]:
    """
    Turn the module's four scan types on with Inspector's own API, as they are in an account where
    Inspector was turned on outside Terraform. Afterwards, turn off what is still on: the test may
    fail before Terraform owns Inspector.

    :param inspector: Inspector in the test's account and Region.
    :param inspector_is_off: The check that Inspector was off before.
    :param keep_after: Leave Inspector as the test left it.
    """
    try:
        inspector.enable([name for name, _ in SCAN_TYPES.values()])
        inspector.wait_for({key: ENABLED for _, key in SCAN_TYPES.values()})
        yield
    finally:
        left_on = inspector.read().not_disabled
        names = [name for name, key in SCAN_TYPES.values() if key in left_on]
        if names and not keep_after:
            LOG.warning(
                "The test left Inspector on: %s. Turning off %s", left_on, names
            )
            inspector.disable(names)
            inspector.wait_for({name: DISABLED for name in left_on})
