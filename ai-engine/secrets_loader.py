
import os
from pathlib import Path


def load_secret(name, required=True):

    file_path = os.getenv(f"{name}_FILE")

    if file_path:
        try:
            value = Path(file_path).read_text(
                encoding="utf-8-sig"
            ).rstrip("\r\n")

        except OSError:
            raise RuntimeError(
                f"Unable to read secret file for {name}"
            ) from None

    else:
        value = os.getenv(name)

    if not value:
        if required:
            raise RuntimeError(
                f"Required secret {name} is missing"
            )

        return None

    return value


def initialize_secrets():

    mongo_uri = load_secret("MONGO_URI")

    if not mongo_uri.startswith(
        ("mongodb://", "mongodb+srv://")
    ):
        raise RuntimeError(
            "Invalid MongoDB URI format"
        )

    os.environ["MONGO_URI"] = mongo_uri

    print(
        "[SECRETS] AI engine secrets initialized",
        flush=True
    )
