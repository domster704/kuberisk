"""Kubernetes resource paths used by the runtime controller."""

from kuberisk.runtime.telemetry.constants import NS

PODS = f"/api/v1/namespaces/{NS}/pods"
INCIDENTS = f"/apis/security.kuberisk.io/v1alpha1/namespaces/{NS}/securityincidents"
POLICIES = f"/apis/cilium.io/v2/namespaces/{NS}/ciliumnetworkpolicies"
MANAGED = "security.kuberisk.io/managed"
EXPIRES = "security.kuberisk.io/expires-at"
SYSTEM = "security-system"
