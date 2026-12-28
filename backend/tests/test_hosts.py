import pytest

from phishscope.detection.hosts import InvalidLink, find_link, parse_target, same_site


@pytest.mark.parametrize(
    ("pasted", "link"),
    [
        ("https://example.com/a?b=1", "https://example.com/a?b=1"),
        ("example.com", "http://example.com"),
        ("FRSC: pay your fine at frscgov.top/ng within 24 hours.", "http://frscgov.top/ng"),
        ("Your parcel is waiting (https://evri-fee.com/x).", "https://evri-fee.com/x"),
        ("hxxps://bad[.]example[.]com/login", "https://bad.example.com/login"),
        ("Hello.There check mail@example.com or www.example.org", "http://www.example.org"),
    ],
)
def test_finds_the_link_in_what_people_paste(pasted: str, link: str) -> None:
    assert find_link(pasted) == link


def test_says_so_when_there_is_no_link() -> None:
    with pytest.raises(InvalidLink, match="couldn't find"):
        find_link("Dear customer, call us now")


def test_finds_the_part_somebody_bought() -> None:
    t = parse_target("https://Login.PayPal.co.uk/signin?x=1")
    assert (t.hostname, t.registrable_domain, t.label) == ("login.paypal.co.uk", "paypal.co.uk", "paypal")
    assert (t.subdomain, t.suffix) == ("login", "co.uk")


def test_foreign_letters_are_kept_in_both_forms() -> None:
    t = parse_target("https://pаypal.com/")  # the first "а" is Cyrillic
    assert t.hostname == "xn--pypal-4ve.com"
    assert t.unicode_label == "pаypal"


@pytest.mark.parametrize("url", ["https://someone.github.io/x", "https://sites.google.com/view/x"])
def test_places_where_anyone_can_publish(url: str) -> None:
    assert parse_target(url).is_shared_host


@pytest.mark.parametrize(
    "url",
    [
        "http://192.168.1.1/",  # a home router
        "http://127.0.0.1:8000/",
        "http://169.254.169.254/latest/meta-data/",  # cloud credentials
        "http://localhost/",
        "http://printer/",
        "javascript:alert(1)",
        "http://example.com:99999/",
        "http://[::1]/",
    ],
)
def test_private_and_broken_addresses_are_refused(url: str) -> None:
    with pytest.raises(InvalidLink):
        parse_target(url)


def test_same_site_compares_what_was_bought() -> None:
    assert same_site("secure.mybank.co.uk", "www.mybank.co.uk")
    assert not same_site("mybank.co.uk", "mybank.co.uk.evil.net")
