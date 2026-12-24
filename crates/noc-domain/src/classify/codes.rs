//! Stable event codes (i18n keys on the client side).
pub const SSH_LOGIN_OK: &str = "ssh.login_ok";
pub const SSH_LOGIN_REPEATED: &str = "ssh.login_repeated";
pub const SSH_LOGIN_FAILED: &str = "ssh.login_failed";
pub const SSH_INVALID_USER: &str = "ssh.invalid_user";
pub const SSH_MAX_AUTH: &str = "ssh.max_auth";
pub const SSH_SESSION_CLOSED: &str = "ssh.session_closed";
pub const SSH_LOG: &str = "ssh.log";
pub const SUDO_COMMAND: &str = "sudo.command";
pub const SUDO_AUTH_FAILED: &str = "sudo.auth_failed";
pub const NFS_DOWN: &str = "nfs.down";
pub const NFS_RECOVERED: &str = "nfs.recovered";
pub const APPARMOR_DENIED: &str = "apparmor.denied";
pub const GPU_DRIVER: &str = "gpu.driver";
pub const KERNEL_OOM: &str = "kernel.oom";
pub const KERNEL_IO_ERROR: &str = "kernel.io_error";
pub const KERNEL_FAULT: &str = "kernel.fault";
pub const USB_DISCONNECT: &str = "usb.disconnect";
pub const KERNEL_LOG: &str = "kernel.log";
pub const LINK_DOWN: &str = "link.down";
pub const LINK_RECOVERED: &str = "link.recovered";
pub const NM_DEVICE_DOWN: &str = "nm.device_down";
pub const NM_DEVICE_RECOVERED: &str = "nm.device_recovered";
pub const NM_OFFLINE: &str = "nm.offline";
pub const NM_ONLINE: &str = "nm.online";
pub const NM_LOG: &str = "nm.log";
pub const WIFI_DOWN: &str = "wifi.down";
pub const WIFI_RECOVERED: &str = "wifi.recovered";
pub const IDENT_LOG: &str = "ident.log";
pub const UNIT_FAILED: &str = "unit.failed";
pub const UNIT_RECOVERED: &str = "unit.recovered";
pub const SYSTEMD_LOG: &str = "systemd.log";
pub const SYS_LOG: &str = "sys.log";
/// A web admin panel (DSM) reports a session it finds unusual; fields service, user, ip, api.
pub const WEB_ACCESS: &str = "web.access";
/// Many different messages from one program within a minute, folded into one event.
pub const LOG_BURST: &str = "log.burst";
pub const ALERT_RAISED: &str = "alert.raised";
pub const ALERT_ESCALATED: &str = "alert.escalated";
pub const ALERT_DEESCALATED: &str = "alert.deescalated";
pub const ALERT_UPDATED: &str = "alert.updated";
pub const ALERT_CLEARED: &str = "alert.cleared";
/// An operator acked, snoozed or muted an alert (raised by the hub, category ALERT); params
/// alert, title, mode, until, by.
pub const ALERT_ACKED: &str = "alert.acked";
/// An ack was lifted: by an operator, or by the hub (params reason: expired | changed |
/// escalated).
pub const ALERT_UNACKED: &str = "alert.unacked";
/// A host went into maintenance (raised by the hub, category SYS); params host, minutes, until,
/// by, reason (free text).
pub const MAINT_STARTED: &str = "maint.started";
/// Maintenance is over; params host, reason (expired | manual), and by when manual.
pub const MAINT_ENDED: &str = "maint.ended";
/// A condition the hub saw but did not raise (too short, part of a shared outage, inside a
/// recurring alert, or during maintenance; params reason, n, last_ms, total_ms, max_ms).
pub const ALERT_SUPPRESSED: &str = "alert.suppressed";
pub const DOCKER_DIED: &str = "docker.died";
pub const DOCKER_STOPPED: &str = "docker.stopped";
pub const DOCKER_OOM: &str = "docker.oom";
pub const DOCKER_STARTED: &str = "docker.started";
pub const DOCKER_RECOVERED: &str = "docker.recovered";
pub const DOCKER_UNHEALTHY: &str = "docker.unhealthy";
pub const DOCKER_HEALTHY: &str = "docker.healthy";
pub const HUB_STARTED: &str = "hub.started";
// Dashboard sign-in (raised by the hub itself, category AUTH).
pub const AUTH_LOGIN_OK: &str = "auth.login_ok";
pub const AUTH_LOGIN_FAILED: &str = "auth.login_failed";
pub const AUTH_LOCKED: &str = "auth.locked";
pub const AUTH_SETUP: &str = "auth.setup";
pub const AUTH_PASSWORD_CHANGED: &str = "auth.password_changed";
pub const AUTH_PIN_SET: &str = "auth.pin_set";
pub const AUTH_PIN_CLEARED: &str = "auth.pin_cleared";
pub const AUTH_SESSION_REVOKED: &str = "auth.session_revoked";
pub const AUTH_LOGOUT: &str = "auth.logout";

// Host actions (raised by the hub, attributed to the target host, category SYS).
pub const ACTION_REQUESTED: &str = "action.requested";
/// A running job reports where it is (agent updates).
pub const ACTION_PROGRESS: &str = "action.progress";
pub const ACTION_DONE: &str = "action.done";
pub const ACTION_FAILED: &str = "action.failed";
pub const ACTION_ROLLED_BACK: &str = "action.rolled_back";
pub const ACTION_REFUSED: &str = "action.refused";
pub const ACTION_LOST: &str = "action.lost";
