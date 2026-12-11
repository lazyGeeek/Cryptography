#!/usr/bin/python3

from Crypto.Cipher import AES
from Crypto.Util.Padding import pad
from Crypto.Random import get_random_bytes

flag = b"flag{SUp3R10ng^$9fl49!))REadW!thCaut!0n}" # 40 chars

key = b"S4perS3cr3tKey!!"
# key = get_random_bytes(16)
cipher = AES.new(key=key, mode=AES.MODE_ECB)

while True:
    print("Choose an action?")
    print("1. Encrypt plaintext with static key")
    print("2. Encrypt part of flag")
    print("3. Encrypt tail end of the flag")
    print("4. Add prefix to the flag")
    print("Other value to exit")

    if (choise := int(input("Choice? "))) == 1:
        pt = input("Data? ").strip().encode()
    elif choise == 2:
        index = int(input("Index? "))
        length = int(input("Length? "))
        pt = flag[index:index+length]
    elif choise == 3:
        length = int(input("Length? "))
        pt = flag[-length:]
    elif choise == 4:
        pt = input("Data? ").strip().encode() + flag
    else:
        break

    # ct = cipher.encrypt(pad(pt, cipher.block_size))
    padded_pt = pad(pt, cipher.block_size) if len(pt) % cipher.block_size else pt
    ct = cipher.encrypt(padded_pt)
    print(f"Result hex: {ct.hex()}\n")

