import re


def allows_credentials(method: str, suffix: str) -> bool:
    if suffix == "":
        return method in {"GET", "POST"}
    if suffix == "/defaults":
        return method == "GET"
    if re.fullmatch(r"/[0-9a-f]{32}", suffix):
        return method in {"PUT", "DELETE"}
    return method == "POST" and re.fullmatch(r"/[0-9a-f]{32}/test", suffix) is not None
