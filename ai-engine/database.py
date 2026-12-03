
import os
from pathlib import Path
from pymongo import MongoClient
from dotenv import load_dotenv

load_dotenv(Path(__file__).with_name(".env"))

MONGO_URI = os.getenv("MONGO_URI")
MONGO_DB = os.getenv("MONGO_DB", "authshield")

client = MongoClient(
    MONGO_URI,
    serverSelectionTimeoutMS=5000
)

db = client[MONGO_DB]

login_events = db["loginevents"]


def check_connection():
    try:
        client.admin.command("ping")
        return True
    except Exception:
        return False


def get_event_count():
    return login_events.count_documents({})


if __name__ == "__main__":
    if check_connection():
        print("MongoDB connected successfully")
        print("Database:", MONGO_DB)
        print("Total login events:", get_event_count())
    else:
        print("MongoDB connection failed")
