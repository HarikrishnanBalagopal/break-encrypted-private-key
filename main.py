#!/usr/bin/env python3

import os
import sys
import json
from typing import List
from pathlib import Path
from argparse import ArgumentParser
from itertools import combinations, permutations
from cryptography.hazmat.primitives.serialization import load_ssh_private_key
from cryptography.hazmat.backends import default_backend

DEFAULT_WORKSPACE_DIR = Path(".").resolve()


def all_options(xs: List[str]):
    for i in range(len(xs)):
        for comb in combinations(xs, r=i):
            for perm in permutations(comb):
                assert isinstance(perm, tuple)
                yield "".join(perm)


def get_key(src_key_path: Path, workspace_dir: Path = DEFAULT_WORKSPACE_DIR) -> Path:
    assert src_key_path.is_file()
    assert workspace_dir.is_dir()
    dest_key_path = workspace_dir / src_key_path.name
    if dest_key_path.is_file():
        # remove the dest key if it exists
        os.chmod(dest_key_path, mode=0o666)
        os.remove(dest_key_path)
    with open(src_key_path, "r", encoding="utf-8") as f:
        orig_key1_data = f.read()
    with open(dest_key_path, "w", encoding="utf-8") as f:
        f.write(orig_key1_data)
    # set restrictive perms so openssh will accept it
    os.chmod(dest_key_path, mode=0o400)
    assert dest_key_path.is_file()
    return dest_key_path


def try_password(src_key_path: Path, password: str) -> bool:
    key_path = get_key(src_key_path=src_key_path)
    passphrase = password.encode(encoding="utf-8")
    try:
        with open(key_path, "rb") as key_file:
            key_data = key_file.read()
        private_key = load_ssh_private_key(
            key_data, password=passphrase, backend=default_backend()
        )
        print("x5 Successfully loaded and decrypted the private key.")
        public_key = private_key.public_key()
        print("x5 Public key extracted from the private key:", public_key)
        return True
    except FileNotFoundError:
        print(f"x4 Error: The key file '{key_path}' was not found.")
    except ValueError as e:
        if "Need bcrypt module" in str(e):
            print(
                "x3 Error: The bcrypt module is required for passphrase support."
                + " Please run 'pip install cryptography[ssh]'."
            )
        else:
            print(
                f"x2 Error: Failed to decrypt the key. The passphrase may be incorrect. ({e})"
            )
    except Exception as e:
        print(f"x1 An unexpected error occurred: {e}")
    return False


def try_passwords(src_key_path: Path, passwords_path: Path) -> bool:
    with open(passwords_path, "r", encoding="utf-8") as f:
        passwords = json.load(f)
    print("passwords to try:", len(passwords))
    success = False
    for i, password in enumerate(passwords):
        print("-" * 64)
        print("try", i, "password:", password)
        success = try_password(src_key_path=src_key_path, password=password)
        if success:
            break
    if not success:
        print("-" * 64)
        print("trying all combinations and permutations")
        new_idx = len(passwords)
        for option in all_options(xs=passwords):
            print("-" * 64)
            print("try", new_idx, "option:", option)
            success = try_password(src_key_path=src_key_path, password=option)
            if success:
                break
            new_idx += 1
    print("-" * 64)
    print("success:", success)
    return success


def get_parser() -> ArgumentParser:
    parser = ArgumentParser(
        description="try a bunch of passwords against an encrypted OpenSSH private key file"
    )
    home_dir = Path(os.getenv("HOME")).resolve()
    key_path = home_dir / ".ssh" / "id_ed25519"
    passwords_path = Path("passwords.json").resolve()
    parser.add_argument(
        "--key", type=Path, default=key_path, help="path to the private key file"
    )
    parser.add_argument(
        "--passwords",
        type=Path,
        default=passwords_path,
        help="path to passwords json file",
    )
    return parser


def parse_args():
    parser = get_parser()
    args = parser.parse_args()
    args.key = args.key.resolve()
    args.passwords = args.passwords.resolve()
    return args


def main():
    args = parse_args()
    success = try_passwords(src_key_path=args.key, passwords_path=args.passwords)
    if not success:
        sys.exit(1)


if __name__ == "__main__":
    main()
