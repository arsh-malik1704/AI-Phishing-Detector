# 🛡️ AI-Powered Phishing Detector & Responder

An interactive Streamlit application that uses domain checks (MX, WHOIS) and a Language Model (via Groq API) to analyze email content, assess phishing risk, and suggest a safe response.

## ✨ Features

- **Email Validation:** Checks sender domain MX records, whitelist, and blacklist.
- **URL Analysis:** Extracts URLs, checks reachability (HTTPS status), and performs WHOIS lookup for domain age.
- **Collapsible Segment Analysis:** Each email chunk is analyzed in a collapsible section for cleaner UI.
- **AI Assessment:** Splits long emails for segment-by-segment analysis and provides a consolidated final risk assessment and response suggestion.

## ⚙️ Installation

**Prerequisites**

* Python 3.8+
* A Groq API Key

## 🚀 Setup

1.  **Clone the repository:**
    ```bash
    git clone https://github.com/arsh-malik1704/AI-Phishing-Detector.git
    cd AI-Phishing-Detector
    ```

2.  **Create a virtual environment (Recommended):**
    ```bash
    python -m venv venv
    # On Windows:
    venv\Scripts\activate
    # On macOS/Linux:
    source venv/bin/activate
    ```

3.  **Install dependencies:**
    ```bash
    pip install -r requirements.txt
    ```

## 🚀 Running the App

1.  **Set the API Key:**
    * For local testing, set the `GROQ_API_KEY` as an environment variable or place it in the `.streamlit/secrets.toml` file (ignored by Git).
    
    * **secrets.toml structure:**
        ```toml
        GROQ_API_KEY="your-key-here"
        ```

2.  **Run the Streamlit app:**
    ```bash
    streamlit run project.py
    ```

## 📝 Dependencies

All required packages are listed in `requirements.txt`.


## 📄 License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.