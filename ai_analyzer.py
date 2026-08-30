"""
AI Incident Response & SOC Triage Assistant
Features:
- Offline Intelligent SOC Engine (MITRE ATT&CK Mapping, Severity Scoring, Remediation Script Generation)
- Optional Live Google Gemini API Integration
"""

import os
import json
import requests
import pandas as pd
from typing import Dict, Any, List


def generate_offline_triage(df: pd.DataFrame, log_type: str) -> Dict[str, Any]:
    """
    Generates a structured SOC incident triage report using built-in security heuristics.
    """
    total_events = len(df)
    suspicious_df = df[df["Severity"].isin(["MEDIUM", "HIGH", "CRITICAL"])]
    threat_count = len(suspicious_df)

    # Calculate Top Malicious IPs
    top_ips = []
    if "Source IP" in df.columns and not suspicious_df.empty:
        ip_counts = suspicious_df["Source IP"].value_counts()
        for ip, count in ip_counts.items():
            if ip not in ["N/A", "127.0.0.1 (Local)"]:
                top_ips.append({"ip": ip, "threat_events": int(count)})

    # Extract detected attack types
    attack_types = suspicious_df["Attack Type"].unique().tolist() if not suspicious_df.empty else ["None Detected"]
    mitre_techniques = suspicious_df["MITRE ATT&CK"].unique().tolist() if not suspicious_df.empty else ["N/A"]

    # Determine Overall Incident Severity
    if "CRITICAL" in df["Severity"].values:
        overall_severity = "🔴 CRITICAL"
        threat_level_desc = "พบการโจมตีระดับวิกฤตที่อาจส่งผลกระทบต่อความสมบูรณ์ของระบบหรือฐานข้อมูลทันที"
    elif "HIGH" in df["Severity"].values:
        overall_severity = "🟠 HIGH"
        threat_level_desc = "พบการพยายามเจาะระบบหรือรันโค้ดอันตราย (Exploitation attempt)"
    elif "MEDIUM" in df["Severity"].values:
        overall_severity = "🟡 MEDIUM"
        threat_level_desc = "พบกิจกรรมสแกนช่องโหว่และค้นหาไฟล์สำคัญ (Reconnaissance / Scanning)"
    else:
        overall_severity = "🟢 LOW / NORMAL"
        threat_level_desc = "ระบบทำงานในเกณฑ์ปกติ ไม่พบพฤติกรรมคุกคามที่มีนัยสำคัญ"

    # Generate Firewall Remediation Commands
    remediation_cmds = []
    for item in top_ips[:5]:
        ip = item["ip"]
        remediation_cmds.append(f"# บล็อก IP {ip} ผ่าน Linux UFW Firewall")
        remediation_cmds.append(f"sudo ufw deny from {ip} to any")
        remediation_cmds.append(f"# บล็อก IP {ip} ผ่าน iptables")
        remediation_cmds.append(f"sudo iptables -A INPUT -s {ip} -j DROP\n")

    # Generate Executive & Technical Summary
    summary_th = f"""
### 📋 สรุปผลการประเมินสถานการณ์ (Executive Summary)
* **ระดับความเสี่ยงโดยรวม:** {overall_severity}
* **สถิติภาพรวม:** ตรวจสอบทั้งหมด **{total_events}** เหตุการณ์, พบกิจกรรมน่าสงสัย **{threat_count}** เหตุการณ์
* **ประเภทภัยคุกคามที่ตรวจพบ:** {', '.join(attack_types)}
* **คำอธิบายสถานการณ์:** {threat_level_desc}

---

### 🎯 การจับคู่กรอบความปลอดภัย (MITRE ATT&CK Mapping)
{chr(10).join([f"- **{m}**" for m in mitre_techniques if m != 'N/A'])}

---

### 🚨 IP ต้นทางที่ตรวจพบการโจมตีมากที่สุด:
{chr(10).join([f"- `IP: {item['ip']}` | กิจกรรมที่น่าสงสัย: {item['threat_events']} ครั้ง" for item in top_ips]) if top_ips else "- ไม่พบ IP ที่มีพฤติกรรมโจมตี"}

---

### 🛠️ ข้อเสนอแนะในการรับมือ (Incident Response Actions - NIST Framework)
1. **Containment (การควบคุมความเสียหาย):** บล็อก IP ต้นทางที่มีคะแนนความเสี่ยงสูงสุดทันทีในระดับ Firewall / Cloudflare
2. **Eradication (การกำจัดช่องโหว่):** 
   - กรณี SQLi: ตรวจสอบและบังคับใช้ Prepared Statements / Parameterized Queries ในโค้ดแอปพลิเคชัน
   - กรณี SSH Brute Force: ปิดการล็อกอินด้วย Password แล้วเปลี่ยนมาใช้ SSH Key-based Authentication พร้อมตั้งค่า Fail2ban
   - กรณี Scanner: ตั้งค่า Web Application Firewall (WAF) บล็อก User-Agents ที่ผิดปกติ
3. **Recovery & Monitoring:** เฝ้าระวัง Log ของระบบอย่างต่อเนื่องในอีก 24-48 ชั่วโมง
"""

    return {
        "overall_severity": overall_severity,
        "summary": summary_th,
        "remediation_commands": "\n".join(remediation_cmds) if remediation_cmds else "# No malicious IPs to block",
        "top_ips": top_ips,
        "attack_types": attack_types,
        "mitre_techniques": mitre_techniques
    }


def analyze_with_gemini(df: pd.DataFrame, api_key: str) -> str:
    """
    Calls Google Gemini API for dynamic AI SOC incident assessment.
    """
    suspicious_df = df[df["Severity"].isin(["MEDIUM", "HIGH", "CRITICAL"])]
    sample_records = suspicious_df.head(15).to_dict(orient="records")

    prompt = f"""
คุณเป็น Senior SOC Analyst และ Cybersecurity Incident Responder ผู้เชี่ยวชาญ
โปรดวิเคราะห์ Security Log ด้านล่างนี้ และสร้าง Incident Triage Report เป็นภาษาไทยที่กระชับ ตรงประเด็น และเป็นมืออาชีพ:

[Log Data ตัวอย่างที่ตรวจพบภัยคุกคาม]:
{json.dumps(sample_records, ensure_ascii=False, indent=2)}

กรุณาสรุปรายงานในรูปแบบดังนี้:
1. Executive Incident Summary (สรุปสิ่งที่เกิดขึ้น ระดับความรุนแรง)
2. Attack Techniques Analysis & MITRE ATT&CK Mapping
3. Root Cause & Potential Impact
4. Recommended Immediate Remediation Steps (Containment, Eradication, Recovery)
"""

    try:
        url = f"https://generativelanguage.googleapis.com/v1beta/models/gemini-1.5-flash:generateContent?key={api_key}"
        headers = {"Content-Type": "application/json"}
        payload = {
            "contents": [{
                "parts": [{"text": prompt}]
            }]
        }
        resp = requests.post(url, headers=headers, json=payload, timeout=25)
        if resp.status_code == 200:
            result = resp.json()
            return result["candidates"][0]["content"]["parts"][0]["text"]
        else:
            return f"❌ Gemini API Error ({resp.status_code}): {resp.text}\n\n*หมายเหตุ: สลับไปใช้การประเมินแบบ Offline Engine ด้านล่างแทน*"
    except Exception as e:
        return f"❌ ไม่สามารถเชื่อมต่อ Gemini API ได้ ({str(e)})\n\n*หมายเหตุ: สลับไปใช้การประเมินแบบ Offline Engine ด้านล่างแทน*"
