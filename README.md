![LeakHunter](https://img.shields.io/badge/LeakHunter-v1.0-red?style=for-the-badge&logo=python&logoColor=white)
![Python](https://img.shields.io/badge/Python-3.8+-blue?style=for-the-badge&logo=python&logoColor=white)
![License](https://img.shields.io/badge/License-MIT-green?style=for-the-badge)
![OSINT](https://img.shields.io/badge/OSINT-Tool-orange?style=for-the-badge)
![Made By](https://img.shields.io/badge/Made%20By-b0dj0x-purple?style=for-the-badge&logo=github&logoColor=white)

<div align="center">

```
 ██▓    ▓█████ ▄▄▄       ██ ▄█▀ ██░ ██  █    ██  ███▄    █ ▄▄▄█████▓▓█████  ██▀███  
▓██▒    ▓█   ▀▒████▄     ██▄█▒ ▓██░ ██▒ ██  ▓██▒ ██ ▀█   █ ▓  ██▒ ▓▒▓█   ▀ ▓██ ▒ ██▒
▒██░    ▒███  ▒██  ▀█▄  ▓███▄░ ▒██▀▀██░▓██  ▒██░▓██  ▀█ ██▒▒ ▓██░ ▒░▒███   ▓██ ░▄█ ▒
▒██░    ▒▓█  ▄░██▄▄▄▄██ ▓██ █▄ ░▓█ ░██ ▓▓█  ░██░▓██▒  ▐▌██▒░ ▓██▓ ░ ▒▓█  ▄ ▒██▀▀█▄  
░██████▒░▒████▒▓█   ▓██▒▒██▒ █▄░▓█▒░██▓▒▒█████▓ ▒██░   ▓██░  ▒██▒ ░ ░▒████▒░██▓ ▒██▒
░ ▒░▓  ░░░ ▒░ ░▒▒   ▓▒█░▒ ▒▒ ▓▒ ▒ ░░▒░▒░▒▓▒ ▒ ▒ ░ ▒░   ▒ ▒   ▒ ░░   ░░ ▒░ ░░ ▒▓ ░▒▓░
░ ░ ▒  ░ ░ ░  ░ ▒   ▒▒ ░░ ░▒ ▒░ ▒ ░▒░ ░░░▒░ ░ ░ ░ ░░   ░ ▒░    ░     ░ ░  ░  ░▒ ░ ▒░
  ░ ░      ░    ░   ▒   ░ ░░ ░  ░  ░░ ░ ░░░ ░ ░    ░   ░ ░   ░         ░     ░░   ░ 
    ░  ░   ░  ░     ░  ░░  ░    ░  ░  ░   ░              ░             ░  ░   ░     
                                                                                    
```

**Threat actor intelligence tool with breach monitoring, password breach checking, and leak source aggregation**

*Free APIs · No API Keys Required · Zero Config*

[![Twitter](https://img.shields.io/badge/Twitter-b0dj0x-1DA1F2?style=flat-square&logo=twitter&logoColor=white)](https://x.com/b0dj0x)
[![GitHub](https://img.shields.io/badge/GitHub-b0dj0x-181717?style=flat-square&logo=github&logoColor=white)](https://github.com/b0dj0x)
[![Website](https://img.shields.io/badge/Website-b0dj0x.cc-00ff88?style=flat-square)](https://b0dj0x.cc)
[![Telegram](https://img.shields.io/badge/Telegram-b0dj0x-26A5E4?style=flat-square&logo=telegram&logoColor=white)](https://t.me/b0dj0x)
[![TryHackMe](https://img.shields.io/badge/TryHackMe-b0dj0x-88cc14?style=flat-square&logo=tryhackme&logoColor=white)](https://tryhackme.com/p/b0dj0x)
[![HackTheBox](https://img.shields.io/badge/HackTheBox-b0dj0x-9FEF00?style=flat-square&logo=hackthebox&logoColor=white)](https://app.hackthebox.com/profile/b0dj0x)

</div>

---

## What is LeakHunter?

Threat actor intelligence tool with breach monitoring, password breach checking, and leak source aggregation

## Features

- 12 APT group profiles (APT28, APT29, Lazarus, FIN7, REvil, etc.)
- Email breach check (XposedOrNot, BreachDirectory, Hudson Rock APIs + 59 OSINT links)
- Username OSINT (20 paste sites + 8 dark web + 9 breach databases)
- Domain leak check (crt.sh + 19 OSINT links)
- Password breach check (HIBP k-anonymity API)
- Breach timeline (2011-2024)
- Leak sources (8 forums + 12 disposable emails + 15 breach DBs + 20 paste sites + 8 dark web)
- Zero config, no API keys needed

## Installation

```bash
git clone https://github.com/b0dj0x/LeakHunter.git
cd LeakHunter
pip install -r requirements.txt
```

## Usage

```bash
python3 leakhunter.py actor APT28
python3 leakhunter.py email user@example.com
python3 leakhunter.py password mypassword
python3 leakhunter.py domain example.com
python3 leakhunter.py breach-timeline
```

## Disclaimer

**For authorized security testing and educational purposes only.** The developer assumes no liability for misuse of this tool. Only use against targets you own or have written authorization to test.

---

## Author

**b0dj0x** - [https://b0dj0x.cc](https://b0dj0x.cc)

[![Twitter](https://img.shields.io/badge/Twitter-b0dj0x-1DA1F2?style=flat-square&logo=twitter&logoColor=white)](https://x.com/b0dj0x)
[![GitHub](https://img.shields.io/badge/GitHub-b0dj0x-181717?style=flat-square&logo=github&logoColor=white)](https://github.com/b0dj0x)
[![Website](https://img.shields.io/badge/Website-b0dj0x.cc-00ff88?style=flat-square)](https://b0dj0x.cc)
[![Telegram](https://img.shields.io/badge/Telegram-b0dj0x-26A5E4?style=flat-square&logo=telegram&logoColor=white)](https://t.me/b0dj0x)
[![TryHackMe](https://img.shields.io/badge/TryHackMe-b0dj0x-88cc14?style=flat-square&logo=tryhackme&logoColor=white)](https://tryhackme.com/p/b0dj0x)
[![HackTheBox](https://img.shields.io/badge/HackTheBox-b0dj0x-9FEF00?style=flat-square&logo=hackthebox&logoColor=white)](https://app.hackthebox.com/profile/b0dj0x)
[![HackerOne](https://img.shields.io/badge/HackerOne-b0dj0x-50413C?style=flat-square&logo=hackerone&logoColor=white)](https://hackerone.com/b0dj0x)
[![Medium](https://img.shields.io/badge/Medium-b0dj0x-000000?style=flat-square&logo=medium&logoColor=white)](https://medium.com/@b0dj0x)

---

*Made with ❤ by b0dj0x*
