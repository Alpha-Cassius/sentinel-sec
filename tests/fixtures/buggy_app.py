"""Application bug & security-hygiene test fixture."""

import random
import requests


def add_item(item, bucket=[]):
    bucket.append(item)
    return bucket


def check_admin(user):
    assert user.get("is_admin"), "Admin required"
    return True


def fetch_status(url):
    try:
        return requests.get(url).status_code
    except:
        pass


def gen_reset_token():
    return "".join(random.choices("abcdef0123456789", k=16))
