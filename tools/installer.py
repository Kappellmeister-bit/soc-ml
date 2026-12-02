#!/usr/bin/env python3
# Установка компонентов
from __future__ import annotations

import argparse
import getpass
import os
import re
import secrets
import shutil
import subprocess
import sys
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit
from urllib.request import build_opener, ProxyHandler
import json

REPO = Path(__file__).resolve().parent.parent
USER_PATTERN = re.compile(r"^[A-Za-z0-9._@-]+$")
HOST_PATTERN = re.compile(r"^[A-Za-z0-9._-]+$")


class InstallationError(RuntimeError):
    pass


def parse_indexer_url(value: str, *, is_server: bool) -> tuple[str, str]:
    # Проверка адреса Indexer
    parsed = urlsplit(value.strip())
    if (parsed.scheme != "https" or not parsed.hostname or parsed.username
            or parsed.password or parsed.path not in ("", "/")
            or parsed.query or parsed.fragment):
        raise InstallationError("Укажите HTTPS-адрес Indexer без пути: https://имя-узла:9200")
    try:
        port = parsed.port or 443
    except ValueError as exc:
        raise InstallationError("Неверный порт Indexer") from exc
    if is_server and port != 9200:
        raise InstallationError("Для обработчика SSH поддерживается порт Indexer 9200")
    host = parsed.hostname
    if not HOST_PATTERN.fullmatch(host):
        raise InstallationError("Используйте имя DNS или IPv4-адрес Indexer")
    # Нормализация адреса
    return f"https://{host}:{port}", host


def parse_env(path: Path) -> dict[str, str]:
    # Чтение конфигурации
    result: dict[str, str] = {}
    if not path.is_file():
        return result
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if "=" not in line:
            raise InstallationError(f"Ошибка формата настроек: {path}")
        k, v = line.split("=", 1)
        result[k.strip()] = v.strip()
    return result


def safe_value(value: str, label: str) -> str:
    if not value or not USER_PATTERN.fullmatch(value):
        raise InstallationError(f"Недопустимое значение: {label}")
    return value


def check_repo(role: str) -> list[Path]:
    paths = [REPO / "tools/install.sh", REPO / "tools/installer.py"]
    if role == "server":
        paths += [REPO / "ml/requirements.txt", REPO / "ml/ssh_workflow_cycle.py",
                  REPO / "ml/ssh_feedback_worker.py", REPO / "ml/ssh_model.py",
                  REPO / "ml/setup_ssh_features.py", REPO / "ml/setup_ssh_predictions.py",
                  REPO / "ml/ssh_prototype.py", REPO / "ml/ssh_prototype_inference.py",
                  REPO / "ml/ssh_inference.py", REPO / "ml/ssh_labels.py",
                  REPO / "ml/setup_ssh_workflow_access.py",
                  REPO / "systemd/soc-ml-shadow.service",
                  REPO / "systemd/soc-ml-shadow.timer",
                  REPO / "systemd/soc-ml-feedback.service",
                  REPO / "systemd/soc-ml-feedback.timer",
                  REPO / "tools/indexer_setup.py", REPO / "tools/ssh_cycle_entrypoint.py",
                  REPO / "ml/network_workflow.py", REPO / "ml/setup_network.py",
                  REPO / "ml/train_network.py", REPO / "tools/network/install.sh",
                  REPO / "systemd/soc-ml-network.service", REPO / "systemd/soc-ml-network.timer",
                  REPO / "systemd/soc-ml-network-feedback.service", REPO / "systemd/soc-ml-network-feedback.timer"]
    else:
        paths += [REPO / "portal/requirements.txt", REPO / "portal/app/main.py",
                  REPO / "portal/app/wazuh_repository.py",
                  REPO / "portal/app/auto_fp.py", REPO / "portal/app/auto_fp_worker.py",
                  REPO / "portal/app/templates/auto_fp_settings.html",
                  REPO / "portal/systemd/soc-ml-portal.service"]
    missing = [p for p in paths if not p.is_file()]
    if missing:
        raise InstallationError("Отсутствуют исходные файлы:\n" + "\n".join(str(p.relative_to(REPO)) for p in missing))
    return paths


def run(*args: str, check=True) -> subprocess.CompletedProcess:
    return subprocess.run(list(map(str, args)), check=check, text=True)


def prompt(label: str, default: str = "") -> str:
    suffix = f" [{default}]" if default else ""
    value = input(f"{label}{suffix}: ").strip()
    return value or default


@dataclass
class Connection:
    url: str
    host: str
    username: str
    ca: Path
    password_path: Path


class Backup:
    def __init__(self, role: str):
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        self.path = Path("/var/backups/security-event-classifier") / f"{role}-{stamp}-{os.getpid()}"
        self.path.mkdir(parents=True, mode=0o700)
        self.saved: dict[Path, Path | None] = {}

    def remember(self, target: Path):
        if target in self.saved:
            return
        if target.exists():
            if not target.is_file():
                raise InstallationError(f"Ожидался файл: {target}")
            snapshot = self.path / target.relative_to("/")
            snapshot.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(target, snapshot)
            self.saved[target] = snapshot
        else:
            self.saved[target] = None

    def write(self, target: Path, content: str, *, mode: int = 0o600):
        self.remember(target)
        target.parent.mkdir(parents=True, exist_ok=True)
        tmp = target.with_name(f".{target.name}.install-{os.getpid()}")
        try:
            with tmp.open("w", encoding="utf-8") as stream:
                stream.write(content)
            tmp.chmod(mode)
            os.replace(tmp, target)
        finally:
            tmp.unlink(missing_ok=True)

    def copy(self, source: Path, target: Path, mode: int = 0o644):
        self.remember(target)
        target.parent.mkdir(parents=True, exist_ok=True)
        tmp = target.with_name(f".{target.name}.install-{os.getpid()}")
        try:
            shutil.copyfile(source, tmp)
            tmp.chmod(mode)
            os.replace(tmp, target)
        finally:
            tmp.unlink(missing_ok=True)

    def rollback(self):
        for path, snapshot in reversed(list(self.saved.items())):
            try:
                if snapshot is None:
                    path.unlink(missing_ok=True)
                else:
                    shutil.copy2(snapshot, path)
            except OSError as exc:
                print(f"Не удалось восстановить {path}: {exc}", file=sys.stderr)
        print(f"Резервная копия: {self.path}", file=sys.stderr)


def acquire_connection(role: str, backup: Backup) -> Connection:
    is_server = role == "server"
    env_path = Path("/etc/soc-ml/indexer.env" if is_server else "/etc/soc-ml-portal.env")
    secret_path = Path("/etc/soc-ml/indexer-password" if is_server else "/etc/soc-ml-portal/indexer-password")
    ca_target = Path("/etc/soc-ml/root-ca.pem" if is_server else "/etc/soc-ml-portal/root-ca.pem")
    current = parse_env(env_path)

    current_url = (f"https://{current['SOCML_INDEXER_HOST']}:9200"
                   if is_server and current.get("SOCML_INDEXER_HOST") else
                   current.get("SOCML_WAZUH_URL", ""))
    url, host = parse_indexer_url(
        current_url or prompt("Адрес Indexer", "https://127.0.0.1:9200" if is_server else ""),
        is_server=is_server)
    user_key = "SOCML_INDEXER_USER" if is_server else "SOCML_WAZUH_USER"
    username = safe_value(current.get(user_key) or prompt("Имя существующего пользователя Indexer"), "имя пользователя")

    if not ca_target.is_file():
        candidates = [Path("/etc/wazuh-indexer/certs/root-ca.pem"),
                      Path("/etc/soc-ml/root-ca.pem"), Path("/etc/soc-ml-portal/root-ca.pem")]
        default_ca = next((str(c) for c in candidates if c.is_file()), "")
        ca_source = Path(prompt("Путь к доверенному сертификату CA Indexer", default_ca))
        if not ca_source.is_file() or not ca_source.stat().st_size:
            raise InstallationError("Сертификат CA не найден или пуст")
        backup.copy(ca_source, ca_target, mode=0o644)

    if not secret_path.is_file():
        password = getpass.getpass("Пароль пользователя Indexer: ")
        if not password:
            raise InstallationError("Пустой пароль Indexer")
        backup.write(secret_path, password + "\n", mode=0o600)
        password = ""
    elif not secret_path.read_text(encoding="utf-8").strip():
        raise InstallationError("Сохранённый пароль Indexer пуст")
    secret_path.chmod(0o600)

    if is_server:
        newenv = (f"SOCML_INDEXER_HOST={host}\nSOCML_INDEXER_USER={username}\n"
                  f"SOCML_INDEXER_CA={ca_target}\nSOCML_INDEXER_PASSWORD_FILE={secret_path}\n")
    else:
        key = current.get("SOCML_PORTAL_SECRET") or secrets.token_hex(32)
        newenv = (f"SOCML_WAZUH_URL={url}\nSOCML_WAZUH_USER={username}\n"
                  f"SOCML_WAZUH_CA={ca_target}\nSOCML_WAZUH_RULES={current.get('SOCML_WAZUH_RULES', '5712,5763,100510,100511')}\n"
                  f"SOCML_WAZUH_DAYS={current.get('SOCML_WAZUH_DAYS', '30')}\n"
                  f"SOCML_WAZUH_LIMIT={current.get('SOCML_WAZUH_LIMIT', '200')}\n"
                  f"SOCML_WAZUH_AGENT={current.get('SOCML_WAZUH_AGENT', '')}\n"
                  f"SOCML_AUTO_FP_POLL_SECONDS={current.get('SOCML_AUTO_FP_POLL_SECONDS', '120')}\n"
                  f"SOCML_PORTAL_SECRET={key}\n")
    if not current or env_path.read_text(encoding="utf-8") != newenv:
        backup.write(env_path, newenv, mode=0o600)
    return Connection(url=url, host=host, username=username, ca=ca_target, password_path=secret_path)


def venv_install(base: Path, req: Path):
    base.mkdir(parents=True, exist_ok=True)
    py = base / ".venv/bin/python"
    if not py.is_file():
        run(sys.executable, "-m", "venv", str(base / ".venv"))
    run(str(py), "-m", "pip", "install", "-r", str(req))
    return py


def install_sources(source: Path, target: Path, backup: Backup, patterns: tuple[str, ...]):
    if not source.is_dir():
        raise InstallationError(f"Нет каталога {source}")
    for pat in patterns:
        for path in sorted(source.rglob(pat)):
            if path.is_file() and "__pycache__" not in path.parts and ".venv" not in path.parts:
                backup.copy(path, target / path.relative_to(source))


def wait_for_portal(timeout_seconds: int = 45):
    url = "http://127.0.0.1:8000/settings/auto-fp"
    last = "нет соединения"
    opener = build_opener(ProxyHandler({}))
    for _ in range(timeout_seconds):
        try:
            with opener.open(url, timeout=2) as response:
                if response.status != 200:
                    last = f"HTTP {response.status}"
                    time.sleep(1)
                    continue
            with opener.open("http://127.0.0.1:8000/healthz", timeout=3) as response:
                state = json.load(response)
                if state.get("status") == "ok":
                    return
                last = "соединение с Indexer не подтверждено (/healthz)"
        except Exception as exc:
            last = type(exc).__name__
        time.sleep(1)
    raise InstallationError(f"Портал не запустился: {last}. Проверьте journalctl -u soc-ml-portal.service")


def server_install(backup: Backup):
    conn = acquire_connection("server", backup)
    basedir = Path("/opt/soc-ml")
    basedir.mkdir(parents=True, exist_ok=True)
    py = venv_install(basedir, REPO / "ml/requirements.txt")
    install_sources(REPO / "ml", basedir / "scripts", backup, ("*.py",))
    backup.copy(REPO / "tools/ssh_cycle_entrypoint.py", basedir / "scripts/ssh_cycle_entrypoint.py")
    # Подготовка индексов
    env = os.environ.copy()
    env.update(SOCML_INDEXER_HOST=conn.host, SOCML_INDEXER_USER=conn.username,
               SOCML_INDEXER_CA=str(conn.ca), SOCML_INDEXER_PASSWORD_FILE=str(conn.password_path))
    subprocess.run([str(py), str(REPO / "tools/indexer_setup.py")], env=env, check=True)
    Path("/var/lib/soc-ml").mkdir(parents=True, exist_ok=True, mode=0o700)
    Path("/var/lib/soc-ml").chmod(0o700)
    unit_files = ("soc-ml-shadow.service", "soc-ml-shadow.timer", "soc-ml-feedback.service", "soc-ml-feedback.timer")
    for unit in unit_files:
        backup.copy(REPO / "systemd" / unit, Path("/etc/systemd/system") / unit)
    # Очистка переопределения службы
    override = Path("/etc/systemd/system/soc-ml-shadow.service.d/10-workflow.conf")
    if override.exists():
        backup.remember(override)
        override.unlink()
    run("systemctl", "daemon-reload")
    run("systemctl", "enable", "--now", "soc-ml-feedback.timer")
    run("systemctl", "start", "soc-ml-feedback.service")
    # Запуск классификации
    run("systemctl", "enable", "--now", "soc-ml-shadow.timer")
    run("systemctl", "start", "soc-ml-shadow.service")
    print("Сервер обработки настроен. Учётные данные сохранены вне Git.")


def portal_install(backup: Backup):
    conn = acquire_connection("portal", backup)
    if not shutil.which("useradd"):
        raise InstallationError("На системе отсутствует useradd")
    if subprocess.run(["id", "socportal"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode:
        run("useradd", "--system", "--home-dir", "/var/lib/soc-ml-portal", "--shell", "/usr/sbin/nologin", "socportal")
    basedir = Path("/opt/soc-ml-portal")
    basedir.mkdir(parents=True, exist_ok=True)
    py = venv_install(basedir, REPO / "portal/requirements.txt")
    install_sources(REPO / "portal/app", basedir / "app", backup, ("*.py", "*.html", "*.css", "*.js"))
    # Права каталога настроек
    state = Path("/var/lib/soc-ml-portal")
    state.mkdir(parents=True, exist_ok=True)
    run("chown", "socportal:socportal", str(state))
    state.chmod(0o700)
    backup.copy(REPO / "portal/systemd/soc-ml-portal.service",
                Path("/etc/systemd/system/soc-ml-portal.service"))
    run("systemctl", "daemon-reload")
    run("systemctl", "enable", "soc-ml-portal.service")
    run("systemctl", "restart", "soc-ml-portal.service")
    wait_for_portal()
    print("Веб-интерфейс доступен: http://<адрес-сервера>:8000/alerts")
    print("Автоматическая классификация по умолчанию выключена.")


def main(argv=None):
    ap = argparse.ArgumentParser(description="Установка классификатора предупреждений")
    ap.add_argument("--check", action="store_true", help="Проверить файлы репозитория без установки")
    ap.add_argument("role", choices=("server", "portal"))
    args = ap.parse_args(argv)
    files = check_repo(args.role)
    if args.check:
        print(f"OK: необходимые файлы для {args.role} найдены ({len(files)})")
        return 0
    if os.geteuid() != 0:
        raise InstallationError("Требуются права root")
    backup = Backup(args.role)
    try:
        if args.role == "server":
            server_install(backup)
        else:
            portal_install(backup)
    except Exception:
        backup.rollback()
        try:
            run("systemctl", "daemon-reload", check=False)
            if args.role == "portal":
                run("systemctl", "restart", "soc-ml-portal.service", check=False)
        except Exception:
            pass
        raise
    print(f"Установка завершена. Резервная копия изменённых файлов: {backup.path}")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (InstallationError, subprocess.CalledProcessError, OSError) as exc:
        print(f"ОШИБКА: {exc}", file=sys.stderr)
        raise SystemExit(2)
