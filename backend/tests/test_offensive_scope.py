"""The lab URL must belong to the lab target (#101), or the gate would protect the wrong host."""

import pytest

from qnsentry.offensive.scope import lab_url_allowed

DOMAIN = "lab.badsecurityinc.be"


@pytest.mark.parametrize(
    "url",
    [
        "http://lab.badsecurityinc.be",
        "https://dev.lab.badsecurityinc.be:8443/portal",
        "http://DEV.Lab.BadSecurityInc.be./",
        "http://127.0.0.1:5000",
        "http://localhost:5000",
        "http://[::1]:5000",
    ],
)
def test_the_lab_itself_and_loopback_are_allowed(url):
    assert lab_url_allowed(DOMAIN, url)


@pytest.mark.parametrize(
    "url",
    [
        "http://badsecurityinc.be",  # the parent is not proven by the lab's record
        "http://evillab.badsecurityinc.be",  # a suffix match without the dot
        "http://lab.badsecurityinc.be.evil.com",
        "http://lab.badsecurityinc.be@evil.com/",  # userinfo trick: the host is evil.com
        "http://10.0.0.5",
        "http://192.168.1.10:8080",
        "http://34.62.105.11",  # even the lab VM by IP: use its name under the domain
        "ftp://lab.badsecurityinc.be",
        "lab.badsecurityinc.be",
        "http://",
    ],
)
def test_anything_else_is_refused(url):
    assert not lab_url_allowed(DOMAIN, url)
