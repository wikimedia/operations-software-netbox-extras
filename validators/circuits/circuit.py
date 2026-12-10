"""Validator class for the Circuit model."""

from typing import Optional

from django.http import HttpRequest

from circuits.choices import CircuitStatusChoices
from circuits.models import Circuit
from extras.validators import CustomValidator

# Circuit types (slugs) facing the Internet, the only ones that can be DDoS protected
INTERNET_TYPES = ("transit", "peering")
# Values of the "state" custom field not allowed per circuit type (slug)
FORBIDDEN_STATES: dict[str, tuple[str, ...]] = {
    "transit": ("drained",),
    "peering": ("drained",),
    "transport": ("dont_export",),
}
# Circuit types (slugs) that must not have any metric set
NO_METRIC_TYPES = ("transit", "peering", "oob")
# Circuit types (slugs) that must not have any state set
NO_STATE_TYPES = ("oob",)


class Main(CustomValidator):
    """Main class referenced in the Netbox config"""

    def validate(self, instance: Circuit, request: Optional[HttpRequest]) -> None:  # noqa: unused-argument
        """Mandatory entry point"""
        circuit_type = instance.type.slug

        # ddos_protected
        # Optional boolean, None means "not set", False is a valid value
        ddos_protected = instance.cf.get("ddos_protected")
        if circuit_type not in INTERNET_TYPES and ddos_protected is not None:
            self.fail(f"Invalid DDoS protected (must only be set on {INTERNET_TYPES} circuits)",
                      field="cf_ddos_protected")
        if (
            circuit_type in INTERNET_TYPES
            and instance.status == CircuitStatusChoices.STATUS_ACTIVE
            and ddos_protected is None
        ):
            self.fail(f"Missing DDoS protected (must be set on active {INTERNET_TYPES} circuits)",
                      field="cf_ddos_protected")

        # metric
        if circuit_type in NO_METRIC_TYPES and instance.cf.get("metric") is not None:
            self.fail(f"Invalid metric (must not be set on {circuit_type} circuits)", field="cf_metric")

        # state
        state = instance.cf.get("state")
        if circuit_type in NO_STATE_TYPES and state:
            self.fail(f"Invalid state (must not be set on {circuit_type} circuits)", field="cf_state")
        elif state and state in FORBIDDEN_STATES.get(circuit_type, ()):
            self.fail(f"Invalid state {state} (must not be one of {FORBIDDEN_STATES[circuit_type]} "
                      f"on {circuit_type} circuits)", field="cf_state")

        # tenant
        if instance.tenant:
            self.fail("Invalid tenant (circuits must not have a tenant)", field="tenant")

        # tags
        # Tags are a many-to-many relation, only available once the circuit exists in the DB
        # and saved after the validation, so this only catches tags already present on the circuit
        if instance.pk and instance.tags.exists():
            self.fail("Invalid tags (circuits must not have tags)", field="tags")
