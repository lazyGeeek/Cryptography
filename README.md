# Cryptography

Python cryptography experiments featuring an AES-ECB encryption oracle and a chosen-plaintext attack that recovers a flag one character at a time.

## Run

Requires Python 3.8+ and pip. From the repository root:

```bash
pip install -r aes_playground/requirements.txt
python3 aes_playground/aes_ecb_cpa_decrypt.py
```

## Libraries

- [PyCryptodome](https://github.com/Legrandin/pycryptodome) — AES encryption and padding ([docs](https://www.pycryptodome.org/)).
- [pwntools](https://github.com/Gallopsled/pwntools) — process interaction for the attack ([docs](https://docs.pwntools.com/en/stable/)).
