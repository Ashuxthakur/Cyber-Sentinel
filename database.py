
import sqlite3
import json
from pathlib import Path

DB_PATH = Path(__file__).resolve().parent / "data" / "investigations.db"

def create_database():

    DB_PATH.parent.mkdir(exist_ok=True)

    with sqlite3.connect(DB_PATH) as conn:

        conn.execute("""
            CREATE TABLE IF NOT EXISTS investigations (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                date_time DATETIME DEFAULT CURRENT_TIMESTAMP,
                phishing_score INTEGER,
                network_score INTEGER,
                malware_score INTEGER,
                log_score INTEGER,
                overall_score INTEGER,
                risk TEXT,
                recommendations TEXT
            )
        """)

def save_investigation(report):

    agents = report["agent_results"]

    with sqlite3.connect(DB_PATH) as conn:

        conn.execute("""
            INSERT INTO investigations (
                phishing_score,
                network_score,
                malware_score,
                log_score,
                overall_score,
                risk,
                recommendations
            )
            VALUES (?, ?, ?, ?, ?, ?, ?)
        """, (
            agents["Phishing Agent"].get("score"),
            agents["Network Agent"].get("score"),
            agents["Malware Agent"].get("score"),
            agents["Log Agent"].get("score"),
            report["overall_score"],
            report["risk"],
            json.dumps(report["recommendations"])
        ))

def get_investigations():

    with sqlite3.connect(DB_PATH) as conn:

        conn.row_factory = sqlite3.Row

        rows = conn.execute("""
            SELECT * FROM investigations
            ORDER BY id DESC
        """).fetchall()

        return [dict(row) for row in rows]

if __name__ == "__main__":

    create_database()

    print("Database created successfully!")
    print("Database location: data/investigations.db")
    print("Total investigations:", len(get_investigations()))

