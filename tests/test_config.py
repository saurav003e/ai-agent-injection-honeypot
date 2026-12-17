import ipaddress

import pytest

from honeypot.config import DEFAULT_SALT, ConfigError, get_settings

GOOD = {
    "env": "production",
    "ip_hash_salt": "x" * 40,
    "beacon_base_url": "https://canary.example",
    "research_contact": "me@lab.example",
}


def test_trusted_proxies_parse_from_comma_list(setenv):
    setenv(trusted_proxies=" 127.0.0.1 , 10.0.0.0/8,2001:db8::/32 ")
    nets = get_settings().trusted_proxies
    assert nets == [
        ipaddress.ip_network("127.0.0.1/32"),
        ipaddress.ip_network("10.0.0.0/8"),
        ipaddress.ip_network("2001:db8::/32"),
    ]


def test_invalid_proxy_cidr_is_rejected(setenv):
    setenv(trusted_proxies="not-a-network")
    with pytest.raises(ValueError, match="does not appear to be"):
        get_settings()


def test_dev_never_blocks(setenv):
    setenv(env="dev", ip_hash_salt=DEFAULT_SALT, beacon_base_url="http://localhost")
    get_settings().validate_for_environment()


def test_valid_production_config_passes(setenv):
    setenv(**GOOD)
    get_settings().validate_for_environment()


@pytest.mark.parametrize(
    ("override", "message"),
    [
        ({"ip_hash_salt": DEFAULT_SALT}, "HP_IP_HASH_SALT"),
        ({"ip_hash_salt": "short"}, "HP_IP_HASH_SALT"),
        ({"beacon_base_url": "http://canary.example"}, "https://"),
        ({"research_contact": "research@example.org"}, "HP_RESEARCH_CONTACT"),
    ],
)
def test_unsafe_production_config_is_refused(setenv, override, message):
    setenv(**{**GOOD, **override})
    with pytest.raises(ConfigError, match=message):
        get_settings().validate_for_environment()


def test_disclosure_url_tolerates_trailing_slash(setenv):
    setenv(beacon_base_url="https://canary.example/")
    assert get_settings().disclosure_url == "https://canary.example/about"


def test_trusted_proxies_accept_a_list_directly():
    from honeypot.config import Settings

    s = Settings(trusted_proxies=["10.0.0.0/8"])  # pyright: ignore[reportArgumentType]
    assert s.trusted_proxies == [ipaddress.ip_network("10.0.0.0/8")]


def test_trusted_proxies_reject_other_types():
    from honeypot.config import Settings

    with pytest.raises(ValueError, match="comma-separated"):
        Settings(trusted_proxies=42)  # pyright: ignore[reportArgumentType]
