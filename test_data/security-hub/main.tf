# The new Security Hub, whose findings GetFindingsV2 reads in OCSF. Not Security Hub CSPM
# (aws_securityhub_account). The finding-shape test turns it on to read Inspector's findings as
# Security Hub returns them; the module doesn't manage Security Hub.
resource "aws_securityhub_account_v2" "this" {}
