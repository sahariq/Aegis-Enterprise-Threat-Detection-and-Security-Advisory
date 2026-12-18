from pathlib import Path

from dotenv import load_dotenv

# Settings already in the environment win over the .env file.
load_dotenv(Path(__file__).resolve().parents[1] / ".env")
