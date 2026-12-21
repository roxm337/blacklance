"""Module registry — all modules discoverable here."""

from .seed import SeedDiscovery
from .subdomain import SubdomainEnum
from .asn_expansion import ASNExpansion
from .keyed_subdomains import KeyedSubdomains
from .wayback import WaybackMachine
from .email_harvest import EmailHarvest
from .tech_detect import TechDetection
from .headers_audit import HeadersAudit
from .threat_intel import ThreatIntel
from .vt_enrich import VirusTotalEnrich
from .reputation_enrich import ReputationEnrich
from .exploit_lookup import ExploitLookup
from .email_security_module import EmailSecurity
from .tls_audit import TLSAudit
from .port_scan_module import PortScan
from .sitemap import SitemapExploit
from .rest_api import RestAPIAudit
from .api_workflows import APIWorkflows
from .cspt_audit import CSPTAudit
from .orm_filter_audit import ORMFilterAudit
from .websocket_audit import WebSocketAudit
from .mcp_audit import MCPAudit
from .ai_conversation_audit import AIConversationAudit
from .pyrit_audit import PyritAudit
from .waf_module import WAFMapping
from .login_enum import LoginEnum
from .misconfig import MisconfigProbes
from .fast_exposure_scan import FastExposureScan
from .cloud_enum import CloudEnum
from .dns_takeover import DNSTakeover
from .content_discovery import ContentDiscovery
from .nuclei_scan import NucleiScan
from .social_media import SocialMedia
from .breach import BreachCheck
from .error_audit import ErrorAudit
from .js_analysis import JSAnalysis
from .graphql_module import GraphQLAudit
from .origin_discovery import OriginDiscovery
from .risk_prioritization import RiskPrioritization
from .deep_crawl import DeepCrawl
from .browser_crawl import BrowserCrawl
from .parameter_discovery import ParameterDiscovery
from .visual_recon import VisualRecon
from .mobile_assets import MobileAssets
from .mobsf_audit import MobSFMobileAudit
from .supplied_audit import SuppliedAudit
from .social_osint import SocialOSINT
from .git_exposure import GitExposure
from .secret_validation import SecretValidation
from .idor_differ import IdorDiffer
from .mass_assignment import MassAssignment
from .business_logic import BusinessLogic
from .prototype_pollution import PrototypePollution
from .xss_scan import XSSScan
from .sqli_scan import SQLiScan
from .ssrf_scan import SSRFScan
from .nosql_scan import NoSQLScan
from .ssti_scan import SSTIScan
from .ssti_rce_scan import SSTIRCEScan
from .lfi_rce_scan import LFIRCEScan
from .command_injection_scan import CommandInjectionScan
from .deserialization_scan import DeserializationScan
from .orm_leak_scan import ORMLeakScan
from .dom_xss_scan import DomXSSScan
from .upload_audit import UploadAudit
from .auth_audit import AuthAudit
from .response_audit import ResponseAudit
from .cors_audit import CORSAudit
from .open_redirect import OpenRedirectScan
from .http_smuggling import HTTPSmuggling
from .saml_audit import SamlAudit
from .cms_deep_scan import CMSDeepScan
from .tech_playbook import TechPlaybook
from .oauth_audit import OAuthAudit
from .cache_audit import CacheAudit
from .account_takeover import AccountTakeover
from .path_traversal import PathTraversal
from .xxe_scan import XXEScan
from .crlf_audit import CRLFAudit
from .auth_bypass import AuthBypass
from .bfla_audit import BFLAAudit
from .file_access_bypass import FileAccessBypass
from .metrics_exposure import MetricsExposure
from .jwt_audit import JWTAudit
from .csrf_audit import CSRFAudit
from .stored_xss import StoredXSS
from .cve_validation import CVEValidation
from .cache_deception import CacheDeception
from .llm_surface import LLMSurface
from .prompt_injection import PromptInjection
from .bounty_submission import BountySubmission
from .attack_planner import LLMAttackPlanner
from .report import Reporting

STAGE_ORDER = [1, 2, 3, 4, 5, 6]

MODULE_REGISTRY = {
    # Stage 1: Seed
    "seed_discovery": {
        "class": SeedDiscovery,
        "stage": 1,
        "detectability": "low",
        "depends_on": [],
        "active": False,
    },
    # Stage 2: Asset Expansion
    "subdomain_enum": {
        "class": SubdomainEnum,
        "stage": 2,
        "detectability": "low",
        "depends_on": ["seed_discovery"],
        "active": False,
    },
    "wayback_machine": {
        "class": WaybackMachine,
        "stage": 2,
        "detectability": "low",
        "depends_on": ["seed_discovery"],
        "active": False,
    },
    "email_harvest": {
        "class": EmailHarvest,
        "stage": 2,
        "detectability": "low",
        "depends_on": ["seed_discovery"],
        "active": False,
    },
    "asn_expansion": {
        "class": ASNExpansion,
        "stage": 2,
        "detectability": "low",
        "depends_on": ["seed_discovery"],
        "active": False,
    },
    "keyed_subdomains": {
        "class": KeyedSubdomains,
        "stage": 2,
        "detectability": "low",
        "depends_on": ["seed_discovery"],
        "active": False,
    },
    # Stage 3: Enrichment
    "tech_detection": {
        "class": TechDetection,
        "stage": 3,
        "detectability": "low",
        "depends_on": ["seed_discovery"],
        "active": False,
    },
    "headers_audit": {
        "class": HeadersAudit,
        "stage": 3,
        "detectability": "low",
        "depends_on": ["tech_detection"],
        "active": False,
    },
    "tls_audit": {
        "class": TLSAudit,
        "stage": 3,
        "detectability": "low",
        "depends_on": ["seed_discovery"],
        "active": False,
    },
    "email_security": {
        "class": EmailSecurity,
        "stage": 3,
        "detectability": "low",
        "depends_on": ["seed_discovery"],
        "active": False,
    },
    "threat_intel": {
        "class": ThreatIntel,
        "stage": 3,
        "detectability": "low",
        "depends_on": ["seed_discovery"],
        "active": False,
    },
    "vt_enrich": {
        "class": VirusTotalEnrich,
        "stage": 3,
        "detectability": "low",
        "depends_on": ["seed_discovery"],
        "active": False,
    },
    "reputation_enrich": {
        "class": ReputationEnrich,
        "stage": 3,
        "detectability": "low",
        "depends_on": ["seed_discovery"],
        "active": False,
    },
    "exploit_lookup": {
        "class": ExploitLookup,
        "stage": 3,
        "detectability": "low",
        "depends_on": ["tech_detection"],
        "active": False,
    },
    "port_scan": {
        "class": PortScan,
        "stage": 3,
        "detectability": "high",
        "depends_on": ["subdomain_enum"],
        "active": True,
    },
    "social_media": {
        "class": SocialMedia,
        "stage": 3,
        "detectability": "low",
        "depends_on": ["seed_discovery"],
        "active": False,
    },
    # Stage 4: Exposure Analysis
    "sitemap_exploit": {
        "class": SitemapExploit,
        "stage": 4,
        "detectability": "low",
        "depends_on": ["tech_detection"],
        "active": False,
    },
    "orm_filter_audit": {
        "class": ORMFilterAudit,
        "stage": 5,
        "detectability": "medium",
        "depends_on": ["parameter_discovery", "rest_api_audit"],
        "active": False,
    },
    "websocket_audit": {
        "class": WebSocketAudit,
        "stage": 5,
        "detectability": "medium",
        "depends_on": ["browser_crawl"],
        "active": False,
    },
    "mcp_audit": {
        "class": MCPAudit,
        "stage": 5,
        "detectability": "medium",
        "depends_on": [],
        "active": False,
    },
    "ai_conversation_audit": {
        "class": AIConversationAudit,
        "stage": 5,
        "detectability": "medium",
        "depends_on": [],
        "active": False,
    },
    "pyrit_audit": {
        "class": PyritAudit,
        "stage": 5,
        "detectability": "medium",
        "depends_on": [],
        "active": False,
    },
    "cspt_audit": {
        "class": CSPTAudit,
        "stage": 4,
        "detectability": "medium",
        "depends_on": ["browser_crawl"],
        "active": False,
    },
    "api_workflows": {
        "class": APIWorkflows,
        "stage": 5,
        "detectability": "high",
        "depends_on": ["rest_api_audit", "graphql_audit"],
        "active": True,
    },
    "rest_api_audit": {
        "class": RestAPIAudit,
        "stage": 4,
        "detectability": "low",
        "depends_on": ["tech_detection"],
        "active": False,
    },
    "graphql_audit": {
        "class": GraphQLAudit,
        "stage": 4,
        "detectability": "low",
        "depends_on": ["tech_detection"],
        "active": False,
    },
    "waf_mapping": {
        "class": WAFMapping,
        "stage": 4,
        "detectability": "low",
        "depends_on": ["tech_detection"],
        "active": False,
    },
    "login_enum": {
        "class": LoginEnum,
        "stage": 4,
        "detectability": "medium",
        "depends_on": ["tech_detection", "email_harvest"],
        "active": False,
    },
    "misconfig_probes": {
        "class": MisconfigProbes,
        "stage": 4,
        "detectability": "low",
        "depends_on": ["tech_detection"],
        "active": False,
    },
    "tech_playbook": {
        "class": TechPlaybook,
        "stage": 4,
        "detectability": "low",
        "depends_on": ["tech_detection"],
        "active": False,
    },
    "oauth_audit": {
        "class": OAuthAudit,
        "stage": 4,
        "detectability": "low",
        "depends_on": ["tech_detection"],
        "active": False,
    },
    "cache_audit": {
        "class": CacheAudit,
        "stage": 4,
        "detectability": "low",
        "depends_on": ["tech_detection"],
        "active": False,
    },
    "account_takeover": {
        "class": AccountTakeover,
        "stage": 5,
        "detectability": "high",
        "depends_on": ["tech_detection"],
        "active": True,
    },
    "path_traversal": {
        "class": PathTraversal,
        "stage": 5,
        "detectability": "medium",
        "depends_on": ["parameter_discovery"],
        "active": True,
    },
    "xxe_scan": {
        "class": XXEScan,
        "stage": 5,
        "detectability": "medium",
        "depends_on": ["tech_detection"],
        "active": True,
    },
    "crlf_audit": {
        "class": CRLFAudit,
        "stage": 5,
        "detectability": "medium",
        "depends_on": ["parameter_discovery"],
        "active": True,
    },
    "bfla_audit": {
        "class": BFLAAudit,
        "stage": 4,
        "detectability": "low",
        "depends_on": ["tech_detection"],
        "active": False,
    },
    "auth_bypass": {
        "class": AuthBypass,
        # Session acquisition: runs at the front of the active phase (stage 4,
        # order=-1) so the SQLi-captured admin session exists before every
        # authenticated module (stage 4 and 5) adopts it via adopt_discovered.
        "stage": 4,
        "order": -1,
        "detectability": "high",
        "depends_on": ["tech_detection"],
        "active": True,
    },
    "file_access_bypass": {
        "class": FileAccessBypass,
        "stage": 5,
        "detectability": "medium",
        "depends_on": ["tech_detection"],
        "active": True,
    },
    "metrics_exposure": {
        "class": MetricsExposure,
        "stage": 4,
        "detectability": "low",
        "depends_on": ["tech_detection"],
        "active": False,
    },
    "jwt_audit": {
        "class": JWTAudit,
        "stage": 5,
        "detectability": "medium",
        "depends_on": ["tech_detection"],
        "active": True,
    },
    "csrf_audit": {
        "class": CSRFAudit,
        "stage": 4,
        "detectability": "low",
        "depends_on": ["tech_detection"],
        "active": False,
    },
    "stored_xss": {
        "class": StoredXSS,
        "stage": 5,
        "detectability": "high",
        "depends_on": ["tech_detection"],
        "active": True,
    },
    "fast_exposure_scan": {
        "class": FastExposureScan,
        "stage": 4,
        "detectability": "low",
        "depends_on": ["tech_detection"],
        "active": False,
    },
    "cloud_enum": {
        "class": CloudEnum,
        "stage": 4,
        "detectability": "low",
        "depends_on": ["seed_discovery"],
        "active": False,
    },
    "dns_takeover": {
        "class": DNSTakeover,
        "stage": 4,
        "detectability": "low",
        "depends_on": ["subdomain_enum"],
        "active": False,
    },
    "js_analysis": {
        "class": JSAnalysis,
        "stage": 4,
        "detectability": "low",
        "depends_on": ["wayback_machine", "tech_detection",
                       "browser_crawl", "deep_crawl"],
        "active": False,
    },
    "origin_discovery": {
        "class": OriginDiscovery,
        "stage": 4,
        "detectability": "low",
        "depends_on": ["seed_discovery", "tech_detection"],
        "active": False,
    },
    "deep_crawl": {
        "class": DeepCrawl,
        "stage": 4,
        "detectability": "medium",
        "depends_on": ["tech_detection"],
        "active": False,
    },
    "browser_crawl": {
        "class": BrowserCrawl,
        "stage": 4,
        "detectability": "medium",
        "depends_on": ["tech_detection"],
        "active": False,
    },
    "parameter_discovery": {
        "class": ParameterDiscovery,
        "stage": 4,
        "detectability": "medium",
        "depends_on": ["wayback_machine"],
        "active": False,
    },
    "visual_recon": {
        "class": VisualRecon,
        "stage": 4,
        "detectability": "medium",
        "depends_on": ["tech_detection"],
        "active": False,
    },
    "mobile_assets": {
        "class": MobileAssets,
        "stage": 4,
        "detectability": "low",
        "depends_on": ["tech_detection"],
        "active": False,
    },
    "mobsf_audit": {
        "class": MobSFMobileAudit,
        "stage": 5,
        "detectability": "low",
        "depends_on": [],
        "active": True,
    },
    "supplied_audit": {
        "class": SuppliedAudit,
        "stage": 5,
        "detectability": "low",
        "depends_on": [],
        "active": True,
    },
    "social_osint": {
        "class": SocialOSINT,
        "stage": 4,
        "detectability": "low",
        "depends_on": ["email_harvest"],
        "active": False,
    },
    "git_exposure": {
        "class": GitExposure,
        "stage": 4,
        "detectability": "medium",
        "depends_on": ["tech_detection"],
        "active": False,
    },
    "secret_validation": {
        "class": SecretValidation,
        "stage": 4,
        "detectability": "low",
        "depends_on": ["js_analysis"],
        "active": False,
    },
    "breach_check": {
        "class": BreachCheck,
        "stage": 4,
        "detectability": "low",
        "depends_on": ["email_harvest"],
        "active": False,
    },
    "error_audit": {
        "class": ErrorAudit,
        "stage": 4,
        "detectability": "low",
        "depends_on": ["tech_detection"],
        "active": True,
    },
    # Stage 5: Active Vulnerability Testing
    "content_discovery": {
        "class": ContentDiscovery,
        "stage": 5,
        "detectability": "high",
        "depends_on": ["tech_detection"],
        "active": True,
    },
    "nuclei_scan": {
        "class": NucleiScan,
        "stage": 5,
        "detectability": "high",
        "depends_on": ["tech_detection"],
        "active": True,
    },
    "cve_validation": {
        "class": CVEValidation,
        "stage": 5,
        "detectability": "high",
        "depends_on": ["tech_detection"],
        "active": True,
    },
    "cache_deception": {
        "class": CacheDeception,
        "stage": 5,
        "detectability": "medium",
        "depends_on": ["tech_detection"],
        "active": True,
    },
    "llm_surface": {
        "class": LLMSurface,
        "stage": 5,
        "detectability": "low",
        "depends_on": ["tech_detection"],
        "active": True,
    },
    "prompt_injection": {
        "class": PromptInjection,
        "stage": 5,
        "detectability": "medium",
        "depends_on": ["llm_surface"],
        "active": True,
    },
    "xss_scan": {
        "class": XSSScan,
        "stage": 5,
        "detectability": "high",
        "depends_on": ["parameter_discovery"],
        "active": True,
    },
    "sqli_scan": {
        "class": SQLiScan,
        "stage": 5,
        "detectability": "high",
        "depends_on": ["parameter_discovery"],
        "active": True,
    },
    "ssrf_scan": {
        "class": SSRFScan,
        "stage": 5,
        "detectability": "high",
        "depends_on": ["parameter_discovery"],
        "active": True,
    },
    "nosql_scan": {
        "class": NoSQLScan,
        "stage": 5,
        "detectability": "medium",
        "depends_on": ["parameter_discovery"],
        "active": True,
    },
    "ssti_scan": {
        "class": SSTIScan,
        "stage": 5,
        "detectability": "medium",
        "depends_on": ["parameter_discovery"],
        "active": True,
    },
    "ssti_rce_scan": {
        "class": SSTIRCEScan,
        "stage": 5,
        "detectability": "high",
        "depends_on": ["parameter_discovery"],
        "active": True,
    },
    "lfi_rce_scan": {
        "class": LFIRCEScan,
        "stage": 5,
        "detectability": "high",
        "depends_on": ["parameter_discovery"],
        "active": True,
    },
    "command_injection_scan": {
        "class": CommandInjectionScan,
        "stage": 5,
        "detectability": "high",
        "depends_on": ["parameter_discovery"],
        "active": True,
    },
    "deserialization_scan": {
        "class": DeserializationScan,
        "stage": 5,
        "detectability": "high",
        "depends_on": ["parameter_discovery"],
        "active": True,
    },
    "orm_leak_scan": {
        "class": ORMLeakScan,
        "stage": 5,
        "detectability": "medium",
        "depends_on": ["parameter_discovery"],
        "active": True,
    },
    "dom_xss_scan": {
        "class": DomXSSScan,
        "stage": 5,
        "detectability": "medium",
        "depends_on": ["parameter_discovery"],
        "active": True,
    },
    "upload_audit": {
        "class": UploadAudit,
        "stage": 5,
        "detectability": "medium",
        "depends_on": ["parameter_discovery"],
        "active": True,
    },
    "auth_audit": {
        "class": AuthAudit,
        "stage": 5,
        "detectability": "high",
        "depends_on": ["parameter_discovery"],
        "active": True,
    },
    "response_audit": {
        "class": ResponseAudit,
        "stage": 5,
        "detectability": "low",
        "depends_on": ["parameter_discovery"],
        "active": True,
    },
    "mass_assignment": {
        "class": MassAssignment,
        "stage": 5,
        "detectability": "medium",
        "depends_on": ["idor_differ"],
        "active": True,
    },
    "business_logic": {
        "class": BusinessLogic,
        "stage": 5,
        "detectability": "medium",
        "depends_on": ["parameter_discovery"],
        "active": True,
    },
    "prototype_pollution": {
        "class": PrototypePollution,
        "stage": 5,
        "detectability": "medium",
        "depends_on": [],
        "active": True,
    },
    "idor_differ": {
        "class": IdorDiffer,
        "stage": 5,
        "detectability": "medium",
        "depends_on": ["subdomain_enum"],
        "active": True,
    },
    "cors_audit": {
        "class": CORSAudit,
        "stage": 5,
        "detectability": "medium",
        "depends_on": ["tech_detection"],
        "active": True,
    },
    "open_redirect": {
        "class": OpenRedirectScan,
        "stage": 5,
        "detectability": "medium",
        "depends_on": ["parameter_discovery"],
        "active": True,
    },
    "http_smuggling": {
        "class": HTTPSmuggling,
        "stage": 5,
        "detectability": "high",
        "depends_on": ["tech_detection"],
        "active": True,
    },
    "saml_audit": {
        "class": SamlAudit,
        "stage": 5,
        "detectability": "medium",
        "depends_on": ["tech_detection"],
        "active": True,
    },
    "cms_deep_scan": {
        "class": CMSDeepScan,
        "stage": 5,
        "detectability": "high",
        "depends_on": ["tech_detection"],
        "active": True,
    },
    # Stage 6: Prioritization and Reporting
    "risk_prioritization": {
        "class": RiskPrioritization,
        "stage": 6,
        "detectability": "low",
        "depends_on": [],
        "active": False,
    },
    "bounty_submission": {
        "class": BountySubmission,
        "stage": 6,
        "detectability": "low",
        "depends_on": ["risk_prioritization"],
        "active": False,
    },
    "attack_planner": {
        "class": LLMAttackPlanner,
        "stage": 6,
        "detectability": "low",
        "depends_on": ["risk_prioritization"],
        "active": False,
    },
    "reporting": {
        "class": Reporting,
        "stage": 6,
        "detectability": "low",
        "depends_on": ["risk_prioritization", "attack_planner"],
        "active": False,
    },
}


def get_module(module_id: str):
    """Get module class by ID."""
    entry = MODULE_REGISTRY.get(module_id)
    if entry:
        return entry["class"]
    return None


def get_modules_by_stage(stage: int) -> list:
    """Get all module IDs for a given stage.

    Within a stage, modules keep registry (insertion) order, except that an
    explicit `order` (default 0) can pull one earlier or push it later. This is
    how session acquisition (auth_bypass, order<0) runs before the authenticated
    modules that adopt its captured session, without churning the registry.
    """
    staged = [(mid, m) for mid, m in MODULE_REGISTRY.items()
              if m["stage"] == stage and not m.get("replaced_by")]
    # Stable sort: equal `order` preserves insertion order.
    staged.sort(key=lambda kv: kv[1].get("order", 0))
    return [mid for mid, _ in staged]


def get_all_module_ids() -> list:
    """Get all module IDs in stage order."""
    result = []
    for stage in STAGE_ORDER:
        result.extend(get_modules_by_stage(stage))
    return result
