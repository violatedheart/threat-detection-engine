"""Install or remove a local background runner using the native service manager."""

import json
import os
import plistlib
import subprocess
import sys
import tempfile
from pathlib import Path

NAME = "threat-detection-engine"
MAC_LABEL = "org.local.threat-detection-engine"
TEMPLATES = Path(__file__).with_name("deploy")


def service_command(config: Path, state: Path) -> list[str]:
    return [sys.executable, "-B", "-m", "tde", "--config", str(config.resolve()), "run", "--service",
            "--state-dir", str(state.resolve()), "--log-file", str(state.resolve() / "service.log")]


def systemd_unit(config: Path, state: Path, scope: str) -> str:
    def quote(value: str | Path) -> str:
        return json.dumps(str(value).replace("%", "%%").replace("$", "$$"), ensure_ascii=False)

    workdir = str(config.resolve().parent)
    if "\n" in workdir or "\r" in workdir or workdir.rstrip() != workdir:
        raise ValueError("service working directory contains unsupported whitespace")
    return (TEMPLATES / f"{scope}.service").read_text().replace("@WORKDIR@", workdir.replace("%", "%%")).replace(
        "@STATE@", quote(state.resolve())
    ).replace("@COMMAND@", " ".join(quote(arg) for arg in service_command(config, state)))


def launch_agent(config: Path, state: Path) -> bytes:
    return plistlib.dumps({
        "Label": MAC_LABEL, "ProgramArguments": service_command(config, state),
        "WorkingDirectory": str(config.resolve().parent), "RunAtLoad": True,
        "KeepAlive": {"SuccessfulExit": False}, "ThrottleInterval": 5,
    })


def run(*command: str) -> None:
    result = subprocess.run(command, check=False)
    if result.returncode:
        raise RuntimeError(f"{command[0]} exited with code {result.returncode}")


def write_atomic(path: Path, content: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as stage:
        stage.write(content)
    Path(stage.name).replace(path)


def linux_service(action: str, config: Path, state: Path, scope: str) -> None:
    if scope == "system":
        import pwd

        if os.geteuid() != 0:
            raise ValueError("system installation requires an administrator; user installation does not")
        target = Path("/etc/systemd/system") / f"{NAME}.service"
        control = ["systemctl"]
        if action == "install":
            account = pwd.getpwnam("tde")
            state.mkdir(mode=0o700, parents=True, exist_ok=True)
            os.chown(state, account.pw_uid, account.pw_gid)
    else:
        if os.geteuid() == 0:
            raise ValueError("install the user service from the unprivileged account")
        base = Path(os.environ.get("XDG_CONFIG_HOME") or (Path.home() / ".config"))
        target = base / "systemd" / "user" / f"{NAME}.service"
        control = ["systemctl", "--user"]
    if action == "install":
        if not config.is_file():
            raise ValueError("the selected config file must exist")
        state.mkdir(mode=0o700, parents=True, exist_ok=True)
        write_atomic(target, systemd_unit(config, state, scope).encode())
        run(*control, "daemon-reload")
        run(*control, "enable", "--now", target.name)
    elif target.exists():
        run(*control, "disable", "--now", target.name)
        target.unlink()
        run(*control, "daemon-reload")


def mac_service(action: str, config: Path, state: Path) -> None:
    path = Path.home() / "Library" / "LaunchAgents" / f"{MAC_LABEL}.plist"
    domain = f"gui/{os.getuid()}"
    if action == "install":
        if path.exists():
            run("launchctl", "bootout", domain, str(path))
        state.mkdir(mode=0o700, parents=True, exist_ok=True)
        write_atomic(path, launch_agent(config, state))
        run("launchctl", "bootstrap", domain, str(path))
    elif path.exists():
        run("launchctl", "bootout", domain, str(path))
        path.unlink()


def windows_service(action: str, config: Path, state: Path) -> None:
    def quote(value: str | Path) -> str:
        return "'" + str(value).replace("'", "''") + "'"

    target = quote(NAME)
    script = "$ErrorActionPreference = 'Stop'\n"
    if action == "install":
        state.mkdir(parents=True, exist_ok=True)
        args = subprocess.list2cmdline(service_command(config, state)[1:])
        script += (
            f"$action = New-ScheduledTaskAction -Execute {quote(sys.executable)} "
            f"-Argument {quote(args)} -WorkingDirectory {quote(config.resolve().parent)}\n"
            "$user = [Security.Principal.WindowsIdentity]::GetCurrent().Name\n"
            "$trigger = New-ScheduledTaskTrigger -AtLogOn -User $user\n"
            "$principal = New-ScheduledTaskPrincipal -UserId $user -LogonType Interactive -RunLevel Limited\n"
            "$settings = New-ScheduledTaskSettingsSet -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) "
            "-ExecutionTimeLimit ([TimeSpan]::Zero) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries\n"
            f"Register-ScheduledTask -TaskName {target} -Action $action -Trigger $trigger "
            "-Principal $principal -Settings $settings -Force | Out-Null\n"
            f"Start-ScheduledTask -TaskName {target}"
        )
    else:
        script += (f"if (Get-ScheduledTask -TaskName {target} -ErrorAction SilentlyContinue) {{\n"
                   f"Stop-ScheduledTask -TaskName {target}\n"
                   f"Unregister-ScheduledTask -TaskName {target} -Confirm:$false\n}}")
    run("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script)


def manage(action: str, config: Path, state: Path | None, scope: str) -> None:
    if action == "install" and not config.is_file():
        raise ValueError("the selected config file must exist")
    state = state or (Path("/var/lib/tde") if scope == "system" else config.resolve().parent / "data/runtime")
    if sys.platform.startswith("linux"):
        linux_service(action, config, state, scope)
    elif scope != "user":
        raise ValueError("use the user service on this platform")
    elif sys.platform == "darwin":
        mac_service(action, config, state)
    elif sys.platform == "win32":
        windows_service(action, config, state)
    else:
        raise ValueError("this platform has no service installer")
