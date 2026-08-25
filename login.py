# creating log in in python

import os
import json
import hashlib
import hmac
import getpass

USERS_FILE = "users.json"


def load_users():
    """خواندن کاربران از فایل"""
    if not os.path.exists(USERS_FILE):
        return {}

    with open(USERS_FILE, "r", encoding="utf-8") as file:
        return json.load(file)


def save_users(users):
    """ذخیره کاربران در فایل"""
    with open(USERS_FILE, "w", encoding="utf-8") as file:
        json.dump(users, file, indent=4)


def hash_password(password, salt=None):
    """هش کردن رمز عبور"""
    if salt is None:
        salt = os.urandom(16)

    password_hash = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt,
        100_000
    )

    return salt.hex(), password_hash.hex()


def verify_password(password, saved_salt, saved_hash):
    """بررسی درست بودن رمز عبور"""
    salt = bytes.fromhex(saved_salt)

    new_hash = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt,
        100_000
    ).hex()

    return hmac.compare_digest(new_hash, saved_hash)


def register():
    users = load_users()

    username = input("نام کاربری جدید: ").strip()

    if username in users:
        print("این نام کاربری قبلاً ثبت شده است.")
        return

    password = getpass.getpass("رمز عبور: ")
    confirm_password = getpass.getpass("تکرار رمز عبور: ")

    if password != confirm_password:
        print("رمزهای عبور یکسان نیستند.")
        return

    if len(password) < 6:
        print("رمز عبور باید حداقل ۶ کاراکتر باشد.")
        return

    salt, password_hash = hash_password(password)

    users[username] = {
        "salt": salt,
        "password_hash": password_hash
    }

    save_users(users)

    print("ثبت‌نام با موفقیت انجام شد.")


def login():
    users = load_users()

    username = input("نام کاربری: ").strip()
    password = getpass.getpass("رمز عبور: ")

    if username not in users:
        print("نام کاربری یا رمز عبور اشتباه است.")
        return

    user_data = users[username]

    if verify_password(
        password,
        user_data["salt"],
        user_data["password_hash"]
    ):
        print(f"ورود موفقیت‌آمیز بود. خوش آمدی {username}!")
    else:
        print("نام کاربری یا رمز عبور اشتباه است.")


def main():
    while True:
        print("\n===== سیستم ورود =====")
        print("1. ثبت‌نام")
        print("2. ورود")
        print("3. خروج")

        choice = input("انتخاب شما: ").strip()

        if choice == "1":
            register()
        elif choice == "2":
            login()
        elif choice == "3":
            print("خروج از برنامه...")
            break
        else:
            print("گزینه نامعتبر است.")


if __name__ == "__main__":
    main()


