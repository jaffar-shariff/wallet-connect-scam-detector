# Wallet-Connect Scam Detector

**Live demo: [wallet-connect-scam-detector.streamlit.app](https://wallet-connect-scam-detector.streamlit.app/)**

Scans crypto-related websites for JavaScript patterns used in wallet-drainer scams — unlimited token approvals, suspicious wallet-access requests, private-key exposure — and returns a clear risk badge (**Safe / Suspicious / Scam**) with the findings behind it.

Built for the Thales GenTech India Hackathon cybersecurity theme. Python · Streamlit · Requests · BeautifulSoup · Pandas.

## Run locally
```bash
pip install streamlit requests beautifulsoup4 pandas
streamlit run app.py
```
Python 3.10+ recommended. Then enter any website URL to scan.

Contributions and feedback welcome — open an issue or PR.
