def generate_key(username: str) -> int:
    acc = 0x539  # 1337
    for i, ch in enumerate(username):
        acc += (ord(ch) ^ 0x2A) * (i + 1)
    return acc

if __name__ == "__main__":
    username = input("Enter username: ").strip()
    print(f"Generated serial key: {generate_key(username)}")