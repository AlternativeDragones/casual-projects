from __future__ import annotations
import argparse
import json
import os
import sys
import tempfile
from dataclasses import dataclass, field
from datetime import datetime
from getpass import getpass
from pathlib import Path
from typing import List, Optional
from base64 import urlsafe_b64encode
from secrets import token_bytes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.backends import default_backend
from cryptography.fernet import Fernet


@dataclass
class Credential:
    name: str
    username: str
    password: str
    url: Optional[str] = None
    notes: Optional[str] = None
    created_at: str = field(default_factory=lambda: datetime.utcnow().isoformat(timespec="seconds") + "Z")


class VaultStore:
    def __init__(self, base: Optional[Path] = None) -> None:
        self.base = base or Path.home() / ".vaultcal"
        self.base.mkdir(parents=True, exist_ok=True)
        self.data_file = self.base / "vault.dat"
        self.salt_file = self.base / "salt.dat"
        self._key: Optional[bytes] = None
        self._vault: List[Credential] = []

    def _derive_key(self, password: str, salt: bytes) -> bytes:
        kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=390000, backend=default_backend())
        return urlsafe_b64encode(kdf.derive(password.encode("utf-8")))

    def _ensure_salt(self) -> bytes:
        if self.salt_file.exists():
            return self.salt_file.read_bytes()
        s = token_bytes(16)
        self.salt_file.write_bytes(s)
        return s

    def _encrypt(self, data: bytes, key: bytes) -> bytes:
        return Fernet(key).encrypt(data)

    def _decrypt(self, token: bytes, key: bytes) -> bytes:
        return Fernet(key).decrypt(token)

    def _read_master(self, prompt: str, env_var: Optional[str] = None) -> str:
        if env_var and os.environ.get(env_var):
            return os.environ[env_var]
        return getpass(prompt)

    def init(self) -> None:
        if self.data_file.exists():
            raise SystemExit("Archivio già esistente")
        self._ensure_salt()
        pw = self._read_master("Master password: ", "VAULT_PASSWORD")
        if not pw:
            raise SystemExit("Master password vuota")
        self._key = self._derive_key(pw, self.salt_file.read_bytes())
        self._vault = []
        self._save()

    def _load_key(self) -> bytes:
        if self._key is not None:
            return self._key
        if not self.salt_file.exists():
            raise SystemExit("Archivio non inizializzato")
        pw = self._read_master("Master password: ", "VAULT_PASSWORD")
        if not pw:
            raise SystemExit("Master password vuota")
        self._key = self._derive_key(pw, self.salt_file.read_bytes())
        return self._key

    def load(self) -> List[Credential]:
        key = self._load_key()
        if not self.data_file.exists():
            raise SystemExit("Archivio non trovato")
        raw = self.data_file.read_bytes()
        data = json.loads(self._decrypt(raw, key).decode("utf-8"))
        self._vault = [Credential(**c) for c in data.get("vault", [])]
        return self._vault

    def _save(self) -> None:
        if self._key is None:
            raise SystemExit("Chiave non disponibile")
        data = json.dumps({"vault": [c.__dict__ for c in self._vault]}, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        token = self._encrypt(data, self._key)
        self.data_file.write_bytes(token)

    def add(self, cred: Credential) -> None:
        self.load()
        if any(x.name == cred.name for x in self._vault):
            raise SystemExit("Nome già presente")
        self._vault.append(cred)
        self._save()

    def get(self, name: str) -> Credential:
        self.load()
        for c in self._vault:
            if c.name == name:
                return c
        raise SystemExit("Credenziale non trovata")

    def list(self) -> List[Credential]:
        self.load()
        return sorted(self._vault, key=lambda x: x.name.lower())

    def delete(self, name: str) -> None:
        self.load()
        before = len(self._vault)
        self._vault = [c for c in self._vault if c.name != name]
        if len(self._vault) == before:
            raise SystemExit("Credenziale non trovata")
        self._save()

    def change_password(self) -> None:
        self.load()
        _ = self._load_key()
        new_pw = self._read_master("Nuova master password: ", "VAULT_PASSWORD_NEW")
        if not new_pw:
            raise SystemExit("Master password vuota")
        salt = self._ensure_salt()
        new_key = self._derive_key(new_pw, salt)
        data = json.dumps({"vault": [c.__dict__ for c in self._vault]}, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        token = self._encrypt(data, new_key)
        self.data_file.write_bytes(token)
        self._key = new_key


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="vault", add_help=True)
    p.add_argument("--base", type=Path)
    sub = p.add_subparsers(dest="cmd")
    s = sub.add_parser("init")
    s = sub.add_parser("add")
    s.add_argument("--name", required=True)
    s.add_argument("--username", required=True)
    s.add_argument("--password", required=True)
    s.add_argument("--url")
    s.add_argument("--notes")
    s = sub.add_parser("get")
    s.add_argument("--name", required=True)
    s = sub.add_parser("list")
    s = sub.add_parser("delete")
    s.add_argument("--name", required=True)
    s = sub.add_parser("passwd")
    s = sub.add_parser("examples")
    s = sub.add_parser("test")
    return p


def print_examples() -> None:
    ex = [
        "python vault.py init",
        "VAULT_PASSWORD=secret python vault.py init",
        "python vault.py add --name sito --username user --password pass",
        "python vault.py list",
        "python vault.py get --name sito",
        "python vault.py delete --name sito",
        "VAULT_PASSWORD=old VAULT_PASSWORD_NEW=new python vault.py passwd",
    ]
    for e in ex:
        print(e)


def run(args: argparse.Namespace) -> None:
    base = args.base if args.base else None
    st = VaultStore(base=base)
    if args.cmd is None:
        print_examples()
        return
    if args.cmd == "init":
        st.init()
        print("OK")
        return
    if args.cmd == "add":
        st.add(Credential(name=args.name, username=args.username, password=args.password, url=args.url, notes=args.notes))
        print("OK")
        return
    if args.cmd == "get":
        c = st.get(args.name)
        print(f"name: {c.name}\nusername: {c.username}\npassword: {c.password}\nurl: {c.url or ''}\nnotes: {c.notes or ''}\ncreated_at: {c.created_at}")
        return
    if args.cmd == "list":
        for c in st.list():
            print(f"{c.name}\t{c.username}")
        return
    if args.cmd == "delete":
        st.delete(args.name)
        print("OK")
        return
    if args.cmd == "passwd":
        st.change_password()
        print("OK")
        return
    if args.cmd == "examples":
        print_examples()
        return
    if args.cmd == "test":
        with tempfile.TemporaryDirectory() as td:
            os.environ["VAULT_PASSWORD"] = "a"
            os.environ["VAULT_PASSWORD_NEW"] = "b"
            tbase = Path(td)
            t = VaultStore(base=tbase)
            t.init()
            t.add(Credential(name="n1", username="u1", password="p1"))
            t.add(Credential(name="n2", username="u2", password="p2"))
            ls = t.list()
            assert [c.name for c in ls] == ["n1", "n2"]
            g = t.get("n1")
            assert g.username == "u1" and g.password == "p1"
            t.delete("n2")
            assert [c.name for c in t.list()] == ["n1"]
            t.change_password()
            t2 = VaultStore(base=tbase)
            os.environ["VAULT_PASSWORD"] = "b"
            assert t2.list()[0].name == "n1"
            print("TESTS OK")
        return


def main(argv: Optional[List[str]] = None) -> None:
    parser = build_parser()
    if argv is None:
        argv = sys.argv[1:]
    if not argv:
        parser.print_help()
        print()
        print_examples()
        return
    args = parser.parse_args(argv)
    run(args)


if __name__ == "__main__":
    main()
