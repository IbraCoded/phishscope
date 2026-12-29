"""How we word a warning that comes from Google.

Google sets rules for this. A warning based on its list must say "may", credit Google and
link to more about that kind of threat. Warnings from our own checks must not credit Google.

https://developers.google.com/safe-browsing/terms
https://developers.google.com/safe-browsing/v4/usage-limits#UserWarnings
"""

from dataclasses import dataclass

from pydantic import BaseModel


@dataclass(frozen=True, slots=True)
class Threat:
    message: str
    learn_more: str | None  # the page Google asks us to link to


_SOFTWARE = Threat(
    "This page may try to put harmful software on your device.",
    "https://developers.google.com/search/docs/advanced/security/malware",
)
# If Google lists more than one kind, we describe the first of these.
_THREATS = {
    "SOCIAL_ENGINEERING": Threat(
        "This page may try to trick you into giving away personal details or installing something.",
        "https://www.antiphishing.org/",
    ),
    "MALWARE": _SOFTWARE,
    "POTENTIALLY_HARMFUL_APPLICATION": _SOFTWARE,
    "UNWANTED_SOFTWARE": Threat(
        "This page may offer programs that cause problems on your device.",
        "https://www.google.com/about/unwanted-software-policy.html",
    ),
}
_UNKNOWN = Threat("This page may be dangerous.", None)


class Credit(BaseModel):
    """Shown directly below Google's reason, which is always the first one."""

    text: str = "Advisory provided by Google"  # Google's exact words
    link: str = "https://developers.google.com/safe-browsing/v4/advisory"
    notice: str = "Google can't guarantee its information is complete or free of mistakes."
    learn_more: str | None


def describe(google_threats: tuple[str, ...]) -> Threat:
    return next((threat for kind, threat in _THREATS.items() if kind in google_threats), _UNKNOWN)
