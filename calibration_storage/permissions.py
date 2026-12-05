"""Calibration IAM point codes and default role grants."""

RUN_READ = "calibration.run.read"
RUN_CREATE = "calibration.run.create"
VERSION_MANAGE = "calibration.version.manage"
VERSION_APPROVE = "calibration.version.approve"

POINTS = (
    (RUN_READ, "Read calibration runs"),
    (RUN_CREATE, "Create a calibration run"),
    (VERSION_MANAGE, "Manage calibration versions"),
    (VERSION_APPROVE, "Approve calibration versions"),
)

ROLE_POINTS = {
    "data_admin": (RUN_READ, RUN_CREATE, VERSION_MANAGE),
    "operations_supervisor": (RUN_READ, VERSION_APPROVE),
    "group_management": (RUN_READ,),
    "system_admin": (),
}
