
"""
CyberGuard AI - Step 12
Synthetic Cybersecurity Evaluation Dataset

50 alerts
25 MITRE ATT&CK techniques
2 alerts per technique

Development: 10 alerts / 5 techniques
Final Test: 40 alerts / 20 techniques

Labels are validated against the local active
MITRE ATT&CK technique CSV.
"""

import csv
import random
from collections import Counter
from pathlib import Path


# ==========================================
# CONFIGURATION
# ==========================================

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"
EVAL_DIR = BASE_DIR / "evaluation"

MITRE_FILE = DATA_DIR / "mitre_techniques.csv"

OUTPUT_FILE = EVAL_DIR / "cybersecurity_alerts_50.csv"
DEV_FILE = EVAL_DIR / "development_alerts.csv"
TEST_FILE = EVAL_DIR / "test_alerts.csv"

SEED = 42


# ==========================================
# SYNTHETIC SECURITY ALERTS
# ==========================================

SCENARIOS = [
    (
        "T1566.001",
        [
            "An employee received an unexpected invoice email "
            "containing a spreadsheet attachment. The attachment "
            "attempted to launch a suspicious process when opened.",

            "A finance mailbox received a forged payment notice "
            "with a document attachment. Endpoint telemetry showed "
            "the document spawning an unauthorized child process."
        ]
    ),
    (
        "T1566.002",
        [
            "Several employees received emails directing them to "
            "a counterfeit company sign-in webpage that requested "
            "their corporate credentials.",

            "A message impersonating the IT help desk contained "
            "a link to an external login portal designed to "
            "collect employee usernames and passwords."
        ]
    ),
    (
        "T1059.001",
        [
            "Endpoint monitoring detected an unexpected PowerShell "
            "process running an encoded command after a user "
            "opened an untrusted file.",

            "A workstation launched PowerShell with suspicious "
            "command-line arguments to execute a downloaded script "
            "without an approved administrative task."
        ]
    ),
    (
        "T1059.003",
        [
            "A Windows workstation unexpectedly launched cmd.exe "
            "to execute a sequence of shell commands from an "
            "unapproved batch file.",

            "Endpoint telemetry recorded cmd.exe executing "
            "multiple system commands initiated by an unknown "
            "background process."
        ]
    ),
    (
        "T1003.001",
        [
            "A suspicious process accessed LSASS process memory "
            "and attempted to read authentication material.",

            "Security monitoring detected an unauthorized "
            "process creating a memory dump of lsass.exe."
        ]
    ),
    (
        "T1003.002",
        [
            "An unauthorized process attempted to read the "
            "Windows Security Account Manager database "
            "to obtain local account password hashes.",

            "A security alert showed an unexpected attempt "
            "to copy the SAM registry hive and associated "
            "system data from a Windows host."
        ]
    ),
    (
        "T1053.005",
        [
            "A new Windows scheduled task was created to "
            "launch an unknown executable every time "
            "a user logged in.",

            "Endpoint monitoring found an unauthorized "
            "scheduled task configured to execute a "
            "suspicious program at regular intervals."
        ]
    ),
    (
        "T1547.001",
        [
            "A new registry Run key entry was created "
            "to launch an unknown executable whenever "
            "the user signed in.",

            "An endpoint alert detected a suspicious "
            "startup-folder shortcut configured to "
            "automatically execute an unapproved program."
        ]
    ),
    (
        "T1113",
        [
            "A suspicious application repeatedly captured "
            "images of the user's desktop without permission.",

            "Endpoint telemetry showed an unauthorized "
            "process collecting screen images while "
            "the user accessed sensitive applications."
        ]
    ),
    (
        "T1115",
        [
            "A background process accessed clipboard "
            "contents immediately after the user copied "
            "sensitive information.",

            "An unauthorized application monitored "
            "clipboard changes and collected copied "
            "text from a workstation."
        ]
    ),
    (
        "T1083",
        [
            "An unknown process recursively listed files "
            "and folders across several directories "
            "before attempting additional actions.",

            "Endpoint logs showed an unauthorized script "
            "enumerating directory contents and file "
            "names on a workstation."
        ]
    ),
    (
        "T1016",
        [
            "An unfamiliar process queried local network "
            "interface settings, IP addresses, routing "
            "information, and DNS configuration.",

            "A workstation executed unexpected commands "
            "to collect network adapter and routing "
            "configuration details."
        ]
    ),
    (
        "T1049",
        [
            "An unknown process enumerated active TCP "
            "connections and listening network sockets "
            "on a compromised workstation.",

            "Endpoint monitoring detected suspicious "
            "commands collecting information about "
            "established network connections."
        ]
    ),
    (
        "T1082",
        [
            "A suspicious process collected operating "
            "system version, hardware details, and "
            "computer configuration information.",

            "Endpoint telemetry showed an unauthorized "
            "program querying the host operating system "
            "and system hardware characteristics."
        ]
    ),
    (
        "T1018",
        [
            "A workstation unexpectedly queried "
            "information about other computers "
            "available on the internal network.",

            "An unauthorized process enumerated "
            "remote hostnames and network computers "
            "within the organization's environment."
        ]
    ),
    (
        "T1021.001",
        [
            "An unusual remote desktop session was "
            "established from one internal workstation "
            "to another using RDP.",

            "Security logs showed an unauthorized "
            "remote interactive desktop connection "
            "to a Windows server."
        ]
    ),
    (
        "T1021.002",
        [
            "An internal host accessed an administrative "
            "SMB share on another computer using "
            "unexpected credentials.",

            "Monitoring detected suspicious remote "
            "file-share access over SMB to an "
            "administrative share on a Windows server."
        ]
    ),
    (
        "T1071.001",
        [
            "A suspicious background process communicated "
            "with an external command server using "
            "repeated HTTP requests.",

            "Network monitoring found an unauthorized "
            "program exchanging command messages "
            "with an external host over HTTPS."
        ]
    ),
    (
        "T1071.004",
        [
            "DNS monitoring detected unusual TXT queries "
            "used to exchange encoded messages with "
            "an external domain.",

            "A compromised workstation repeatedly "
            "communicated with an external server "
            "using abnormal DNS request patterns."
        ]
    ),
    (
        "T1041",
        [
            "An unauthorized process transferred "
            "confidential files to an external host "
            "through an established command channel.",

            "Network telemetry showed sensitive "
            "documents being sent to an external "
            "server over an existing attacker-controlled "
            "communication connection."
        ]
    ),
    (
        "T1560.001",
        [
            "An unknown process used a command-line "
            "archive utility to compress sensitive "
            "documents into a single archive.",

            "Endpoint logs showed an unauthorized "
            "program invoking an archiving tool "
            "to package collected files."
        ]
    ),
    (
        "T1486",
        [
            "Numerous business documents became "
            "unreadable after an unauthorized process "
            "encrypted their contents and displayed "
            "a ransom message.",

            "A server experienced widespread file "
            "encryption by an unknown process, "
            "followed by a demand for payment."
        ]
    ),
    (
        "T1490",
        [
            "A suspicious process deleted Windows "
            "volume shadow copies shortly before "
            "a ransomware incident.",

            "System monitoring detected an unauthorized "
            "attempt to remove backup recovery "
            "snapshots from a Windows machine."
        ]
    ),
    (
        "T1070.004",
        [
            "Endpoint monitoring detected an unauthorized "
            "process deleting files containing evidence "
            "of earlier suspicious activity.",

            "A suspicious program removed temporary "
            "payload files and execution artifacts "
            "from a compromised workstation."
        ]
    ),
    (
        "T1098",
        [
            "An existing user account was modified "
            "to add an unauthorized authentication "
            "credential and maintain access.",

            "Identity monitoring detected an unexpected "
            "change to a user account that added "
            "a new attacker-controlled authentication "
            "method."
        ]
    )
]


# ==========================================
# LOAD ACTIVE MITRE TECHNIQUES
# ==========================================

def load_valid_mitre_techniques():

    if not MITRE_FILE.exists():
        raise FileNotFoundError(
            f"Missing MITRE CSV: {MITRE_FILE}"
        )

    with open(
        MITRE_FILE,
        "r",
        encoding="utf-8",
        newline=""
    ) as file:

        reader = csv.DictReader(file)

        return {
            row["technique_id"]: row
            for row in reader
        }


# ==========================================
# WRITE DATASET TO CSV
# ==========================================

def write_csv(path, rows):

    fieldnames = [
        "alert_id",
        "split",
        "security_alert",
        "expected_technique_id",
        "expected_technique_name",
        "mitre_reference"
    ]

    with open(
        path,
        "w",
        encoding="utf-8",
        newline=""
    ) as file:

        writer = csv.DictWriter(
            file,
            fieldnames=fieldnames
        )

        writer.writeheader()
        writer.writerows(rows)


# ==========================================
# GENERATE AND VALIDATE DATASET
# ==========================================

def create_dataset():

    EVAL_DIR.mkdir(
        parents=True,
        exist_ok=True
    )

    mitre_lookup = load_valid_mitre_techniques()

    missing = [
        technique_id
        for technique_id, _ in SCENARIOS
        if technique_id not in mitre_lookup
    ]

    if missing:
        raise ValueError(
            "These technique IDs are missing "
            f"from your MITRE dataset: {missing}"
        )

    if len(SCENARIOS) != 25:
        raise ValueError(
            "Expected exactly 25 techniques."
        )

    technique_ids = [
        technique_id
        for technique_id, _ in SCENARIOS
    ]

    if len(set(technique_ids)) != 25:
        raise ValueError(
            "Duplicate technique IDs detected."
        )

    for technique_id, alerts in SCENARIOS:

        if len(alerts) != 2:
            raise ValueError(
                f"{technique_id} must have 2 alerts."
            )

    # Split by technique to reduce test leakage.
    rng = random.Random(SEED)

    shuffled_ids = technique_ids.copy()
    rng.shuffle(shuffled_ids)

    development_ids = set(shuffled_ids[:5])

    rows = []

    for technique_id, alerts in SCENARIOS:

        technique = mitre_lookup[technique_id]

        split = (
            "development"
            if technique_id in development_ids
            else "test"
        )

        for alert in alerts:

            rows.append({
                "alert_id": f"A{len(rows) + 1:03d}",
                "split": split,
                "security_alert": alert,
                "expected_technique_id": technique_id,
                "expected_technique_name": technique["name"],
                "mitre_reference": technique["url"]
            })

    development_rows = [
        row for row in rows
        if row["split"] == "development"
    ]

    test_rows = [
        row for row in rows
        if row["split"] == "test"
    ]

    dev_labels = {
        row["expected_technique_id"]
        for row in development_rows
    }

    test_labels = {
        row["expected_technique_id"]
        for row in test_rows
    }

    assert dev_labels.isdisjoint(test_labels)
    assert len(rows) == 50
    assert len(development_rows) == 10
    assert len(test_rows) == 40
    assert len(set(r["security_alert"] for r in rows)) == 50

    write_csv(OUTPUT_FILE, rows)
    write_csv(DEV_FILE, development_rows)
    write_csv(TEST_FILE, test_rows)

    print("=" * 60)
    print("CYBERGUARD AI - EVALUATION DATASET")
    print("=" * 60)

    print("Total alerts:", len(rows))
    print("Unique techniques:", len(SCENARIOS))
    print("Development alerts:", len(development_rows))
    print("Final test alerts:", len(test_rows))

    print("\nAttack technique distribution:")

    counts = Counter(
        row["expected_technique_id"]
        for row in rows
    )

    for technique_id, count in sorted(counts.items()):
        print(f"{technique_id}: {count} alerts")

    print("\nDataset saved to:")
    print(OUTPUT_FILE)

    print("\nDevelopment dataset:")
    print(DEV_FILE)

    print("\nFinal test dataset:")
    print(TEST_FILE)

    print("\nDataset generation completed successfully!")


if __name__ == "__main__":
    create_dataset()
