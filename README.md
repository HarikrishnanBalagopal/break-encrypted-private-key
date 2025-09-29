# Overview

This script breaks encrypted private keys by using a dictionary attack.
That just means you provide a list of good candidate strings in a JSON file (e.g. `passwords.json`).
And then the script will try all possible combinations and permutations of those strings to decrypt the key.

## Usage

```shell
pip install -r requirements.txt
```

```shell
python3 main.py
```
