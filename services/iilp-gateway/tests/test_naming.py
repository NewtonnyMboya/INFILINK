import pytest

from naming import IILPNameError, format_iilp_name, naming_scope, parse_iilp_name
from fastapi import HTTPException
from app import validate_logical_address


def test_global_name_is_canonical_and_global_by_default():
    parsed = parse_iilp_name("iilp://infilink/Payments")
    assert parsed.canonical == "iilp://infilink/payments"
    assert parsed.name == "payments"
    assert parsed.scope == "global"
    assert parsed.country_code is None


def test_explicit_country_suffix_scopes_name_without_changing_global_namespace():
    parsed = parse_iilp_name("iilp://infilink/Payments.KE")
    assert parsed.canonical == "iilp://infilink/payments.ke"
    assert parsed.scope == "country"
    assert parsed.country_code == "KE"


def test_subpaths_are_canonicalized():
    parsed = parse_iilp_name("iilp://infilink/payments.ke/API/v1")
    assert parsed.canonical == "iilp://infilink/payments.ke/api/v1"
    assert parsed.path == ("api", "v1")


def test_formatter_uses_global_scope_unless_country_is_explicit():
    assert format_iilp_name("payments") == "iilp://infilink/payments"
    assert format_iilp_name("payments", "ke", ["api", "v1"]) == "iilp://infilink/payments.ke/api/v1"


def test_scope_selection_never_guesses_country():
    assert naming_scope() == ("global", None)
    assert naming_scope("ke") == ("country", "KE")


@pytest.mark.parametrize("value", [
    "iilp://other/payments",
    "https://infilink/payments",
    "iilp://infilink/",
    "iilp://infilink/payments/",
    "iilp://infilink/payments//api",
    "iilp://infilink/payments.zz",
    "iilp://infilink/admin",
    "iilp://infilink/payments?target=example.com",
    "iilp://infilink/payments#fragment",
    "iilp://infilink/payments%2fadmin",
    "iilp://infilink/payments/../admin",
    "iilp://infilink/-invalid",
    "iilp://infilink/pay ments",
])
def test_invalid_names_are_rejected(value):
    with pytest.raises(IILPNameError):
        parse_iilp_name(value)


def test_invalid_country_code_is_rejected_by_formatter():
    with pytest.raises(IILPNameError):
        format_iilp_name("payments", "zz")



def test_gateway_uses_canonical_global_and_country_scoped_names():
    assert validate_logical_address("iilp://infilink/Payments") == "iilp://infilink/payments"
    assert validate_logical_address("iilp://infilink/Payments.KE/API") == "iilp://infilink/payments.ke/api"


@pytest.mark.parametrize("value", [
    "iilp://infilink/admin",
    "iilp://infilink/payments.zz",
    "iilp://infilink/payments?target=https://example.com",
    "iilp://infilink/payments/../admin",
])
def test_gateway_rejects_invalid_new_namespace_names(value):
    with pytest.raises(HTTPException) as error:
        validate_logical_address(value)
    assert error.value.status_code == 422


def test_legacy_logical_addresses_remain_accepted_during_migration():
    assert validate_logical_address("iilp://payments.example/payments") == "iilp://payments.example/payments"
