
# 🛡️ Cybersecurity Log Analyzer

A Python-based cybersecurity dashboard that analyzes server authentication logs and identifies suspicious login activity, repeated failed login attempts, and potential brute-force attacks.

## 🚀 Features

- Upload authentication logs in TXT and LOG formats.
- Detect failed and successful login attempts.
- Identify suspicious IP addresses.
- Detect potential brute-force activity using a configurable threshold.
- Visualize login activity using interactive charts.
- View detailed authentication log records.
- Download security analysis reports.

## 🛠️ Technologies Used

- Python
- Streamlit
- Pandas
- Plotly
- Regular Expressions (Regex)

## 📂 Project Structure

```text
Cybersecurity-Log-Threat-Analyzer/
│
├── app.py
├── requirements.txt
├── README.md
└── sample_logs.txt
```

## ⚙️ Installation and Setup

### 1. Clone the repository

```bash
git clone https://github.com/YOUR-USERNAME/Cybersecurity-Log-Threat-Analyzer.git
```

### 2. Navigate to the project folder

```bash
cd Cybersecurity-Log-Threat-Analyzer
```

### 3. Create a virtual environment

```bash
python -m venv venv
```

### 4. Activate the virtual environment

Windows PowerShell:

```powershell
.\venv\Scripts\Activate.ps1
```

### 5. Install dependencies

```bash
pip install -r requirements.txt
```

### 6. Run the application

```bash
python -m streamlit run app.py
```

## 📊 Sample Analysis

The application was tested using sample authentication logs.

| Metric | Result |
|---|---:|
| Total Log Entries | 8 |
| Failed Login Attempts | 6 |
| Successful Login Attempts | 2 |
| Suspicious IP Addresses | 1 |

The application identified repeated failed login attempts from a sample IP address and flagged potential brute-force activity.

## 🔮 Future Improvements

- Geo-location analysis of suspicious IP addresses.
- Real-time log monitoring.
- Email alerts for suspicious activities.
- Advanced anomaly detection using machine learning.
- Export reports in PDF format.

## 👩‍💻 Author

Keerthi Priya Konduru
