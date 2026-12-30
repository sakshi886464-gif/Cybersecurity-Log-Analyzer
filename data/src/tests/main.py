
from datetime import datetime


# =================================
# SEVERITY CLASSIFICATION
# =================================

def get_severity(score):

    if score >= 80:
        return "CRITICAL"

    elif score >= 60:
        return "HIGH"

    elif score >= 30:
        return "MEDIUM"

    else:
        return "LOW"


# =================================
# INITIALIZE DATA STRUCTURES
# =================================

failed_times = {}
port_attempts = {}
suspicious_logins = []

brute_force_count = 0
port_scan_count = 0
suspicious_login_count = 0


# =================================
# READ AND VALIDATE LOG FILE
# =================================

with open("data/logs.txt", "r") as file:

    for line in file:

        parts = line.strip().split(",")

        if len(parts) != 5:
            print("Invalid log skipped:", line.strip())
            continue

        try:
            time = datetime.strptime(
                parts[0], "%Y-%m-%d %H:%M:%S"
            )
        except ValueError:
            print("Invalid timestamp skipped:", parts[0])
            continue

        ip = parts[1].strip()
        username = parts[2].strip()
        event = parts[3].strip()
        value = parts[4].strip()

        if not ip:
            print("Invalid IP skipped")
            continue

        if event not in ["LOGIN", "PORT_SCAN"]:
            print("Invalid event skipped:", event)
            continue

        if event == "LOGIN" and value not in ["FAILED", "SUCCESS"]:
            print("Invalid login value skipped:", value)
            continue

        if event == "PORT_SCAN":

            try:
                port = int(value)
            except ValueError:
                print("Invalid port skipped:", value)
                continue

            if port < 1 or port > 65535:
                print("Invalid port skipped:", value)
                continue

        # Failed login collection
        if event == "LOGIN" and value == "FAILED":

            if ip not in failed_times:
                failed_times[ip] = []

            failed_times[ip].append(time)

        # Port scan collection
        elif event == "PORT_SCAN":

            if ip not in port_attempts:
                port_attempts[ip] = []

            port_attempts[ip].append(port)

        # Suspicious login collection
        if event == "LOGIN" and value == "SUCCESS":

            if 0 <= time.hour < 5:
                suspicious_logins.append((time, ip, username))


# =================================
# BRUTE FORCE DETECTION
# =================================

print("BRUTE FORCE DETECTION")
print("----------------------")

for ip in failed_times:

    times = sorted(failed_times[ip])

    for i in range(len(times)):

        count = 0

        for j in range(i, len(times)):

            difference = (times[j] - times[i]).total_seconds()

            if difference <= 60:
                count += 1
            else:
                break

        if count >= 3:

            brute_force_count += 1

            if count >= 7:
                score = 100
            elif count >= 5:
                score = 80
            else:
                score = 60

            severity = get_severity(score)

            print("🚨 Possible Brute Force Attack")
            print("IP:", ip)
            print("Failed Attempts:", count)
            print("Risk Score:", score, "/100")
            print("Severity:", severity)
            print()

            break


# =================================
# PORT SCAN DETECTION
# =================================

print("PORT SCAN DETECTION")
print("-------------------")

for ip in port_attempts:

    ports = sorted(set(port_attempts[ip]))

    if len(ports) >= 5:

        port_scan_count += 1

        if len(ports) >= 10:
            score = 100
        elif len(ports) >= 7:
            score = 80
        else:
            score = 60

        severity = get_severity(score)

        print("🚨 Possible Port Scan")
        print("IP:", ip)
        print("Ports Scanned:", len(ports))
        print("Ports:", ports)
        print("Risk Score:", score, "/100")
        print("Severity:", severity)
        print()


# =================================
# SUSPICIOUS LOGIN DETECTION
# =================================

print("SUSPICIOUS LOGIN DETECTION")
print("--------------------------")

for login in suspicious_logins:

    suspicious_login_count += 1

    time, ip, username = login

    score = 60
    severity = get_severity(score)

    print("⚠️ Suspicious Login")
    print("Time:", time)
    print("IP:", ip)
    print("Username:", username)
    print("Risk Score:", score, "/100")
    print("Severity:", severity)
    print()


# =================================
# OVERALL THREAT SUMMARY
# =================================

total_threats = (
    brute_force_count
    + port_scan_count
    + suspicious_login_count
)

print("\nOVERALL THREAT SUMMARY")
print("----------------------")
print("Brute Force Attacks:", brute_force_count)
print("Port Scans:", port_scan_count)
print("Suspicious Logins:", suspicious_login_count)
print("Total Threats Detected:", total_threats)

if total_threats == 0:
    print("Security Status: SAFE")
else:
    print("Security Status: THREATS DETECTED")


# =================================
# SAVE THREAT REPORT
# =================================

with open("data/report.txt", "w") as report:

    report.write("OVERALL THREAT SUMMARY\n")
    report.write("----------------------\n")

    report.write(f"Brute Force Attacks: {brute_force_count}\n")
    report.write(f"Port Scans: {port_scan_count}\n")
    report.write(f"Suspicious Logins: {suspicious_login_count}\n")
    report.write(f"Total Threats Detected: {total_threats}\n")

    if total_threats == 0:
        report.write("Security Status: SAFE\n")
    else:
        report.write("Security Status: THREATS DETECTED\n")

print("\nThreat report saved successfully!")
