"""CWE, OWASP Top 10, and OWASP WSTG reference metadata by finding category."""

from __future__ import annotations

from dataclasses import dataclass

from app.core.enums import FindingCategory


@dataclass(frozen=True)
class CategoryReference:
    """Authoritative taxonomy and reference links for a finding category."""

    cwe_id: str
    owasp_category: str
    wstg_id: str
    references: tuple[str, ...]


_CATEGORY_REFS: dict[FindingCategory, CategoryReference] = {
    FindingCategory.SECURITY_HEADERS: CategoryReference(
        cwe_id="CWE-693",
        owasp_category="A05:2021 - Security Misconfiguration",
        wstg_id="WSTG-CONF-07 / WSTG-CLNT-09",
        references=(
            "https://owasp.org/Top10/A05_2021-Security_Misconfiguration/",
            "https://cwe.mitre.org/data/definitions/693.html",
            "https://owasp.org/www-project-web-security-testing-guide/",
        ),
    ),
    FindingCategory.TRANSPORT_TLS: CategoryReference(
        cwe_id="CWE-319",
        owasp_category="A02:2021 - Cryptographic Failures",
        wstg_id="WSTG-CRYP-01 / WSTG-CRYP-03",
        references=(
            "https://owasp.org/Top10/A02_2021-Cryptographic_Failures/",
            "https://cwe.mitre.org/data/definitions/319.html",
        ),
    ),
    FindingCategory.COOKIES: CategoryReference(
        cwe_id="CWE-614",
        owasp_category="A05:2021 - Security Misconfiguration",
        wstg_id="WSTG-SESS-02",
        references=(
            "https://cwe.mitre.org/data/definitions/614.html",
            "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/06-Session_Management_Testing/02-Testing_for_Cookies_Attributes",
        ),
    ),
    FindingCategory.INFORMATION_DISCLOSURE: CategoryReference(
        cwe_id="CWE-200",
        owasp_category="A01:2021 - Broken Access Control / A05:2021",
        wstg_id="WSTG-INFO-02 / WSTG-ERRH-01",
        references=(
            "https://cwe.mitre.org/data/definitions/200.html",
            "https://owasp.org/Top10/A05_2021-Security_Misconfiguration/",
        ),
    ),
    FindingCategory.CORS: CategoryReference(
        cwe_id="CWE-942",
        owasp_category="A05:2021 - Security Misconfiguration",
        wstg_id="WSTG-CLNT-07",
        references=(
            "https://cwe.mitre.org/data/definitions/942.html",
            "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/11-Client-side_Testing/07-Testing_Cross_Origin_Resource_Sharing",
        ),
    ),
    FindingCategory.HTTP_METHODS: CategoryReference(
        cwe_id="CWE-749",
        owasp_category="A05:2021 - Security Misconfiguration",
        wstg_id="WSTG-CONF-06",
        references=("https://cwe.mitre.org/data/definitions/749.html",),
    ),
    FindingCategory.WAF_CDN: CategoryReference(
        cwe_id="CWE-200",
        owasp_category="Informational Observation",
        wstg_id="WSTG-INFO-02",
        references=("https://owasp.org/www-project-web-security-testing-guide/",),
    ),
    FindingCategory.TECHNOLOGY: CategoryReference(
        cwe_id="CWE-200",
        owasp_category="A06:2021 - Vulnerable and Outdated Components",
        wstg_id="WSTG-INFO-08",
        references=("https://owasp.org/Top10/A06_2021-Vulnerable_and_Outdated_Components/",),
    ),
    FindingCategory.SQL_INJECTION: CategoryReference(
        cwe_id="CWE-89",
        owasp_category="A03:2021 - Injection",
        wstg_id="WSTG-INPV-05",
        references=(
            "https://owasp.org/Top10/A03_2021-Injection/",
            "https://cwe.mitre.org/data/definitions/89.html",
            "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Input_Validation_Testing/05-Testing_for_SQL_Injection",
        ),
    ),
    FindingCategory.XSS: CategoryReference(
        cwe_id="CWE-79",
        owasp_category="A03:2021 - Injection",
        wstg_id="WSTG-INPV-01",
        references=(
            "https://owasp.org/Top10/A03_2021-Injection/",
            "https://cwe.mitre.org/data/definitions/79.html",
            "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Input_Validation_Testing/01-Testing_for_Reflected_Cross_Site_Scripting",
        ),
    ),
    FindingCategory.CSRF: CategoryReference(
        cwe_id="CWE-352",
        owasp_category="A01:2021 - Broken Access Control",
        wstg_id="WSTG-SESS-05",
        references=(
            "https://cwe.mitre.org/data/definitions/352.html",
            "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/06-Session_Management_Testing/05-Testing_for_Cross_Site_Request_Forgery",
        ),
    ),
    FindingCategory.ACCESS_CONTROL: CategoryReference(
        cwe_id="CWE-639",
        owasp_category="A01:2021 - Broken Access Control",
        wstg_id="WSTG-ATHZ-04",
        references=(
            "https://owasp.org/Top10/A01_2021-Broken_Access_Control/",
            "https://cwe.mitre.org/data/definitions/639.html",
        ),
    ),
    FindingCategory.OPEN_REDIRECT: CategoryReference(
        cwe_id="CWE-601",
        owasp_category="A01:2021 - Broken Access Control",
        wstg_id="WSTG-CLNT-04",
        references=("https://cwe.mitre.org/data/definitions/601.html",),
    ),
    FindingCategory.SESSION_MANAGEMENT: CategoryReference(
        cwe_id="CWE-384",
        owasp_category="A07:2021 - Identification and Authentication Failures",
        wstg_id="WSTG-SESS-01",
        references=("https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/",),
    ),
    FindingCategory.AUTHENTICATION: CategoryReference(
        cwe_id="CWE-287",
        owasp_category="A07:2021 - Identification and Authentication Failures",
        wstg_id="WSTG-ATHN-01",
        references=("https://cwe.mitre.org/data/definitions/287.html",),
    ),
    FindingCategory.API_SECURITY: CategoryReference(
        cwe_id="CWE-284",
        owasp_category="OWASP API Security Top 10",
        wstg_id="WSTG-APIT-01",
        references=("https://owasp.org/www-project-api-security/",),
    ),
    FindingCategory.SSRF: CategoryReference(
        cwe_id="CWE-918",
        owasp_category="A10:2021 - Server-Side Request Forgery",
        wstg_id="WSTG-INPV-19",
        references=("https://cwe.mitre.org/data/definitions/918.html",),
    ),
    FindingCategory.PATH_TRAVERSAL: CategoryReference(
        cwe_id="CWE-22",
        owasp_category="A01:2021 - Broken Access Control",
        wstg_id="WSTG-ATHZ-01",
        references=("https://cwe.mitre.org/data/definitions/22.html",),
    ),
    FindingCategory.INPUT_VALIDATION: CategoryReference(
        cwe_id="CWE-20",
        owasp_category="A03:2021 - Injection",
        wstg_id="WSTG-INPV-00",
        references=("https://cwe.mitre.org/data/definitions/20.html",),
    ),
    FindingCategory.THREAT_INTELLIGENCE: CategoryReference(
        cwe_id="CWE-1104",
        owasp_category="A06:2021 - Vulnerable and Outdated Components",
        wstg_id="WSTG-INFO-08",
        references=("https://nvd.nist.gov/developers",),
    ),
}


def get_category_reference(category: FindingCategory) -> CategoryReference:
    """Return canonical CWE/OWASP/WSTG reference metadata for a category."""
    return _CATEGORY_REFS.get(
        category,
        CategoryReference(
            cwe_id="CWE-693",
            owasp_category="OWASP Web Security Assessment",
            wstg_id="WSTG-INFO-01",
            references=("https://owasp.org/Top10/",),
        ),
    )
