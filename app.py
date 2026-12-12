import streamlit as st
import pandas as pd
import chromadb
import time
import re

from pathlib import Path
from sentence_transformers import SentenceTransformer
from langchain_ollama import ChatOllama
from langchain_core.output_parsers import StrOutputParser

from evaluation.evaluate_final import (
    create_prompt,
    retrieve_context,
    extract_primary_id,
    load_mitre_ids,
    EMBEDDING_MODEL,
    LLM_MODEL,
    DB_DIR
)


BASE_DIR = Path(__file__).resolve().parent
RESULTS_DIR = BASE_DIR / "results"
FIGURES_DIR = RESULTS_DIR / "figures"


st.set_page_config(
    page_title="CyberGuard AI",
    page_icon="🛡️",
    layout="wide"
)


@st.cache_resource
def load_ai_models():

    llm = ChatOllama(
        model=LLM_MODEL,
        temperature=0
    )

    chains = {
        mode: create_prompt(mode)
        | llm
        | StrOutputParser()
        for mode in ("A", "B", "C")
    }

    mitre_ids = load_mitre_ids()

    return chains, mitre_ids


@st.cache_resource
def load_retrieval_system():

    embedding_model = SentenceTransformer(
        EMBEDDING_MODEL
    )

    client = chromadb.PersistentClient(
        path=str(DB_DIR)
    )

    collection = client.get_collection(
        "mitre_attack"
    )

    return embedding_model, collection


def analyze_threat(alert, mode):

    chains, mitre_ids = load_ai_models()

    context = ""

    if mode != "A":

        embedding_model, collection = (
            load_retrieval_system()
        )

    start = time.perf_counter()

    if mode == "A":

        response = chains[mode].invoke({
            "alert": alert
        })

    else:

        context = retrieve_context(
            alert,
            embedding_model,
            collection
        )

        response = chains[mode].invoke({
            "alert": alert,
            "context": context
        })

    elapsed = time.perf_counter() - start

    predicted_id = extract_primary_id(
        response
    )

    name_match = re.search(
        r"(?im)^PRIMARY_TECHNIQUE_NAME:"
        r"[ \t]*(.+)$",
        response
    )

    generated_name = (
        name_match.group(1).strip()
        if name_match
        else "Not available"
    )

    official_name = mitre_ids.get(
        predicted_id,
        "Not found in active knowledge base"
    )

    return {
        "response": response,
        "technique_id": predicted_id,
        "generated_name": generated_name,
        "official_name": official_name,
        "valid_id": predicted_id in mitre_ids,
        "response_time": elapsed,
        "context": context
    }


# Application header

st.title("🛡️ CyberGuard AI")

st.subheader(
    "Intelligent Cybersecurity Threat Analysis"
)

st.caption(
    "LLM | Retrieval-Augmented Generation "
    "| Advanced Prompt Engineering"
)


# Sidebar navigation

st.sidebar.title("CyberGuard AI")

page = st.sidebar.radio(
    "Navigation",
    [
        "Threat Analysis",
        "Research Dashboard",
        "About Project"
    ]
)

st.sidebar.divider()

st.sidebar.info(
    "AI Engine: Llama 3.2\n\n"
    "Knowledge Base: MITRE ATT&CK\n\n"
    "Retrieval: Top-5"
)


# PAGE 1: Threat Analysis

if page == "Threat Analysis":

    st.header("Cybersecurity Threat Analysis")

    model_options = {
        "Model A - LLM Only": "A",
        "Model B - Basic RAG": "B",
        "Model C - Advanced RAG": "C"
    }

    selected_model = st.selectbox(
        "Select AI Model",
        list(model_options.keys()),
        index=2
    )

    alert = st.text_area(
        "Enter Cybersecurity Alert",
        height=180,
        placeholder=(
            "Describe a suspicious "
            "cybersecurity event..."
        )
    )

    expected_id = st.text_input(
        "Expected MITRE Technique ID (optional)",
        placeholder="T1486",
        help="Enter the independently established ground truth for evaluation only."
    ).strip().upper()

    st.caption(
        "Research prototype. Avoid entering "
        "passwords or confidential information."
    )

    if st.button(
        "Analyze Threat",
        type="primary"
    ):

        if not alert.strip():

            st.warning(
                "Please enter a cybersecurity alert."
            )

        elif expected_id and expected_id not in load_ai_models()[1]:
            st.warning("Enter a valid expected MITRE ID from the active knowledge base.")
            st.session_state.pop("analysis_result", None)

        else:

            st.session_state.pop(
                "analysis_result", None
            )

            try:

                with st.spinner(
                    "CyberGuard AI is analyzing "
                    "the security alert..."
                ):

                    result = analyze_threat(
                        alert,
                        model_options[selected_model]
                    )

                    result["model"] = selected_model
                    result["alert"] = alert
                    result["expected_id"] = expected_id
                    result["correct"] = (
                        result["technique_id"] == expected_id
                        if expected_id else None
                    )

                    st.session_state[
                        "analysis_result"
                    ] = result

            except Exception as error:

                st.error(
                    "Threat analysis failed."
                )

                st.write(str(error))

                st.info(
                    "Check that Ollama is running "
                    "and the local model is available."
                )

    if "analysis_result" in st.session_state:

        result = st.session_state[
            "analysis_result"
        ]

        st.divider()

        st.header("Threat Analysis Results")

        st.caption(
            "Analyzed using: " + result["model"]
        )

        st.write(
            "Analyzed alert:", result["alert"]
        )

        col1, col2, col3 = st.columns(3)

        col1.metric(
            "MITRE Technique ID",
            result["technique_id"]
        )

        col2.metric(
            "Response Time",
            f"{result['response_time']:.2f}s"
        )

        col3.metric(
            "Identifier Status",
            "Valid" if result["valid_id"]
            else "Unverified"
        )

        st.subheader("Classification Evaluation")
        expected = result.get("expected_id", "")
        correct = result.get("correct")
        if expected:
            e1, e2, e3 = st.columns(3)
            e1.metric("Expected MITRE ID", expected)
            e2.metric("Classification", "Correct" if correct else "Incorrect")
            e3.metric("Single-alert score", "100%" if correct else "0%")
            if correct:
                st.success("The predicted ID matches the expected ID.")
            else:
                st.error("The predicted ID does not match the expected ID.")
            st.caption("Exact-match score for this alert only, not overall model accuracy.")
        else:
            st.info("Enter an expected MITRE ID and analyze again to evaluate correctness.")

        st.subheader("Technique Name")

        st.write(
            "AI-generated name:",
            result["generated_name"]
        )

        st.write(
            "Official MITRE name:",
            result["official_name"]
        )

        if result["valid_id"]:

            technique_path = (
                result["technique_id"]
                .replace(".", "/")
            )

            st.markdown(
                "[View official MITRE technique]"
                "(https://attack.mitre.org/"
                f"techniques/{technique_path}/)"
            )

            st.success(
                "The predicted ID exists in "
                "the active MITRE knowledge base."
            )

        else:

            st.warning(
                "The predicted ID could not be "
                "verified against the knowledge base."
            )

        st.subheader("Complete AI Analysis")

        st.text(result["response"])

        if result["context"]:

            with st.expander(
                "View Retrieved MITRE Evidence"
            ):

                st.text(result["context"])

        report = (
            "CYBERGUARD AI - THREAT REPORT\n\n"
            f"Model: {result['model']}\n\n"
            f"Alert: {result['alert']}\n\n"
            f"Technique ID: "
            f"{result['technique_id']}\n"
            f"Official name: "
            f"{result['official_name']}\n"
            f"Valid ID: {result['valid_id']}\n"
            f"Expected ID: {expected or 'Not supplied'}\n"
            f"Classification: {('Correct' if correct else 'Incorrect') if expected else 'Not evaluated'}\n"
            f"Single-alert score: {('100%' if correct else '0%') if expected else 'Not evaluated'}\n"
            f"Response time: "
            f"{result['response_time']:.2f}s\n\n"
            f"{result['response']}\n\n"
            "RETRIEVED EVIDENCE:\n"
            f"{result['context']}\n\n"
            "Research prototype. "
            "Human verification required."
        )

        st.download_button(
            label="Download Threat Report",
            data=report,
            file_name="cyberguard_threat_report.txt",
            mime="text/plain"
        )

        st.warning(
            "A valid MITRE ID does not guarantee "
            "a correct threat classification. "
            "Human verification is required."
        )


# PAGE 2: Research Dashboard

elif page == "Research Dashboard":

    st.header("Research Performance Dashboard")

    metrics = pd.read_csv(
        RESULTS_DIR / "final_metrics.csv"
    ).set_index("model")

    retrieval = pd.read_csv(
        RESULTS_DIR / "final_retrieval_results.csv"
    )

    col1, col2, col3 = st.columns(3)

    col1.metric(
        "LLM Accuracy",
        f"{metrics.loc['A', 'accuracy_percent']:.1f}%"
    )

    col2.metric(
        "Basic RAG Accuracy",
        f"{metrics.loc['B', 'accuracy_percent']:.1f}%"
    )

    col3.metric(
        "Advanced RAG Accuracy",
        f"{metrics.loc['C', 'accuracy_percent']:.1f}%"
    )

    st.divider()

    col4, col5, col6 = st.columns(3)

    col4.metric(
        "Model C Valid ID Rate",
        f"{metrics.loc['C', 'valid_id_rate_percent']:.1f}%"
    )

    col5.metric(
        "Top-5 Retrieval",
        f"{retrieval['hit_at_5'].mean() * 100:.1f}%"
    )

    col6.metric(
        "Final Test Alerts",
        len(retrieval)
    )

    st.subheader("Final Evaluation Results")

    st.dataframe(metrics)

    st.subheader("Research Figures")

    figures = sorted(
        FIGURES_DIR.glob("*.png")
    )

    if figures:

        for i in range(0, len(figures), 2):

            columns = st.columns(2)

            for column, figure in zip(
                columns,
                figures[i:i + 2]
            ):

                column.image(
                    str(figure),
                    use_container_width=True
                )

    else:

        st.warning(
            "Research figures not found."
        )

    st.caption(
        "Results are based on 40 held-out "
        "synthetic cybersecurity alerts."
    )


# PAGE 3: About Project

elif page == "About Project":

    st.header("About CyberGuard AI")

    st.write("""
    CyberGuard AI is an intelligent cybersecurity
    research prototype designed to evaluate the
    effectiveness of large language models,
    retrieval-augmented generation, and advanced
    prompt engineering for threat analysis.
    """)

    st.subheader("Research Objectives")

    st.markdown("""
    - Improve MITRE ATT&CK classification accuracy.
    - Reduce invalid technique identifiers.
    - Improve reference reliability.
    - Evaluate retrieval effectiveness.
    - Compare AI response times.
    - Support defensive cybersecurity analysis.
    """)

    st.subheader("System Architecture")

    st.code(
        "Security Alert\n"
        "      |\n"
        "Model Selection\n"
        "      |\n"
        "MITRE Retrieval (Models B and C)\n"
        "      |\n"
        "Llama 3.2\n"
        "      |\n"
        "Technique ID Verification\n"
        "      |\n"
        "Threat Analysis Report",
        language="text"
    )

    st.subheader("Technologies")

    st.markdown("""
    - Python
    - LangChain
    - Ollama Llama 3.2
    - ChromaDB
    - Sentence Transformers
    - MITRE ATT&CK
    - Streamlit
    """)

    st.subheader("Research Dataset")

    st.write("Total synthetic alerts: 50")
    st.write("Development alerts: 10")
    st.write("Final test alerts: 40")
    st.write("MITRE knowledge base: 706 techniques")

    st.warning(
        "CyberGuard AI is an academic research "
        "prototype, not a production security system."
    )