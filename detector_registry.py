"""Explicit registry for every additional detector in the project specification."""
from csrf_detector import CSRFDetector
from open_redirect_detector import OpenRedirectDetector
from path_traversal_detector import PathTraversalDetector
from file_inclusion_detector import FileInclusionDetector
from ssrf_detector import SSRFDetector
from command_injection_detector import CommandInjectionDetector
from authentication_detector import AuthenticationDetector
from authorization_detector import AuthorizationDetector
from cors_detector import CORSDetector
from http_method_detector import HTTPMethodDetector
from information_disclosure_detector import InformationDisclosureDetector
from sensitive_data_detector import SensitiveDataDetector
from exposed_endpoint_detector import ExposedEndpointDetector
from misconfiguration_detector import MisconfigurationDetector
from tls_detector import TLSDetector
from file_upload_detector import FileUploadDetector
from wordpress_detector import WordPressDetector
from cve_detector import CVEDetector
from xxe_detector import XXEDetector
from ssti_detector import SSTIDetector
from deserialization_detector import DeserializationDetector
from prototype_pollution_detector import PrototypePollutionDetector
from graphql_detector import GraphQLDetector
from websocket_detector import WebSocketDetector

DETECTOR_CLASSES = (
    CSRFDetector, OpenRedirectDetector, PathTraversalDetector, FileInclusionDetector,
    SSRFDetector, CommandInjectionDetector, AuthenticationDetector, AuthorizationDetector,
    CORSDetector, HTTPMethodDetector, InformationDisclosureDetector, SensitiveDataDetector,
    ExposedEndpointDetector, MisconfigurationDetector, TLSDetector, FileUploadDetector,
    WordPressDetector, CVEDetector, XXEDetector, SSTIDetector, DeserializationDetector,
    PrototypePollutionDetector, GraphQLDetector, WebSocketDetector,
)

DETECTOR_NAMES = {cls.key: cls.name for cls in DETECTOR_CLASSES}
