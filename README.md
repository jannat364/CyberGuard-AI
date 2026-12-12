# CyberGuard AI
## Intelligent Cybersecurity Threat Analysis

Author: Miftahul Jannat
University of New Haven

## Project Overview
CyberGuard AI is an AI-based cybersecurity threat analysis application that identifies MITRE ATT&CK techniques and provides defensive recommendations.

## Models
- Model A: LLM Only
- Model B: LLM + Basic RAG
- Model C: LLM + RAG + Advanced Prompt Engineering

## Technologies
- Python 3.12
- Streamlit
- LangChain
- Ollama Llama 3.2
- ChromaDB
- Sentence Transformers
- MITRE ATT&CK

## Dataset
- 706 MITRE ATT&CK techniques
- 50 synthetic cybersecurity alerts
- 10 development alerts
- 40 final evaluation alerts

## Installation

1. Install Python 3.12.
2. Install Ollama from https://ollama.com.
3. Open a terminal in the project folder.
4. Run the following commands:

python -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt
ollama pull llama3.2

## Run the Application

streamlit run app.py

## How to Use
1. Select an AI model.
2. Enter a cybersecurity alert.
3. Optionally enter the expected MITRE technique ID.
4. Click Analyze Threat.
5. Review the predicted technique and recommendations.

## Final Experimental Results

Model A Accuracy: 0%
Model B Accuracy: 55%
Model C Accuracy: 57.5%

## Project Structure

app.py - Main application
src/ - Source code
data/ - Datasets
evaluation/ - Evaluation scripts
results/ - Experimental results and figures
chroma_db/ - Vector database
requirements.txt - Python dependencies

## Limitations
The system was evaluated using synthetic alerts.
Real-world performance requires further validation.
AI-generated recommendations require human verification.

## Reference
https://attack.mitre.org/
