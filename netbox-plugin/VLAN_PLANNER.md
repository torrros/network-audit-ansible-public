# VLAN Planner

The planner analyzes network topology and device configuration
to prepare VLAN change plans.

## Workflow

1. Collect device configuration and LLDP information.
2. Analyze existing topology and VLAN membership.
3. Generate a proposed change plan.
4. Perform prechecks and review the proposed commands.
5. Approve supported operations explicitly.
6. Verify the resulting configuration.

Execution and rollback depend on platform capabilities.
Test changes in an isolated laboratory before production use.

No production topology or device inventory is included.
