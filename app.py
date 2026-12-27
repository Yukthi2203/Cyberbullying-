
import streamlit as st

from database import create_database, get_analysis_history
from agents.config import SHARED_LABELS
from agents.orchestrator import OrchestratorAgent

st.set_page_config(
    page_title="RIO | Cyberbullying Detection",
    page_icon="🛡️",
    layout="centered",
)

create_database()

st.title("🛡️ RIO")
st.subheader("Intelligent Cyberbullying Detection Framework")
st.write("Enter a comment below to analyse it for cyberbullying.")


@st.cache_resource
def get_orchestrator():
    return OrchestratorAgent(mock_mode_if_missing=True, save_to_db=True)


orchestrator = get_orchestrator()
classifier = orchestrator.classification
active_models = []
if classifier.bert_available:
    active_models.append("BERT")
if classifier.deberta_available:
    active_models.append("DeBERTa-v3")
if classifier.roberta_available:
    active_models.append("RoBERTa")
if classifier.combined_available:
    active_models.append("Combined (datasets_zip)")

if active_models:
    st.success(f"Active trained models: {', '.join(active_models)}")
else:
    st.info("No local model checkpoints found. The keyword fallback pipeline is active.")

comment = st.text_area(
    "Enter a comment",
    height=150,
    placeholder="Type or paste a comment here...",
)
if st.button("Analyse Comment", type="primary"):
    if not comment.strip():
        st.warning("Please enter a comment first.")
        with st.spinner("Multi-Agent pipeline analysing comment..."):
            result = orchestrator.process(comment)

        st.subheader("Analysis Results")
        if result.is_cyberbullying:
            prediction = ", ".join(result.final_labels)
            st.error(f"Potential harmful content detected! (Severity: {result.severity})")
            st.write("**Detected categories:**", prediction)
        else:
            prediction = "Not Cyberbullying"
            st.success("No harmful categories detected. Content appears safe.")

        st.write(f"**Confidence:** {result.confidence:.2%}")
        st.write(f"**Pipeline Latency:** {result.latency_ms:.1f} ms")
        st.success("Analysis saved successfully in RIO database.")

        st.write("### Category probabilities (Ensemble)")
        ensemble_scores = result.per_model_scores.get("ensemble", {})
        for label in SHARED_LABELS:
            probability = ensemble_scores.get(label, 0.0)
            st.write(f"**{label}:** {probability:.2%}")
            st.progress(min(1.0, max(0.0, probability)))

        with st.expander("View per-model predictions"):
            for model_name in ("combined", "bert", "deberta", "roberta"):
                st.write(f"**{model_name.title()}:**", result.per_model_scores.get(model_name, {}))

        st.caption(
            "RIO is a prototype. Predictions may be inaccurate "
            "and should be reviewed by a human."
        )

st.divider()
st.subheader("📊 Analysis History")
history = get_analysis_history()

if history:
    st.write(f"Total analyses stored: {len(history)}")
    for record in history:
        with st.expander(f"Analysis #{record[0]} - {record[4]}"):
            st.write("**Comment:**", record[1])
            st.write("**Prediction:**", record[2])
            st.write("**Confidence:**", f"{record[3]:.2%}")
            st.write("**Date:**", record[4])
else:
    st.info("No analysis history available yet.")

