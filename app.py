import os
import streamlit as st

st.set_page_config(page_title="TrustLens — Privacy Firewall", page_icon="🛡️", layout="wide")

# 1. Server-side secrets (never shown in UI)
GEMINI_API_KEY = st.secrets.get("GEMINI_API_KEY", os.getenv("GEMINI_API_KEY", ""))
MONGO_URI = st.secrets.get("MONGO_URI", os.getenv("MONGO_URI", ""))

# 2. Session auth state
if "user" not in st.session_state:
    st.session_state["user"] = None
if "gemini_model" not in st.session_state:
    st.session_state["gemini_model"] = "gemini-2.5-flash"


def render_login_view():
    st.title("🛡️ TrustLens — Sign In")
    st.caption("Sign in to access the AI Privacy Firewall and audit logs.")
    with st.form("login_form"):
        email = st.text_input("Email", placeholder="analyst@company.com")
        password = st.text_input("Password", type="password")
        submitted = st.form_submit_button("Sign In")
    if submitted and email.strip():
        st.session_state["user"] = {"email": email.strip(), "role": "Security Analyst"}
        st.rerun()


def render_sidebar():
    user = st.session_state["user"]
    with st.sidebar:
        st.markdown(f"**Signed in:** {user['email']}")
        st.caption(f"Role: {user['role']}")

        with st.expander("Settings", expanded=False):
            st.session_state["gemini_model"] = st.selectbox(
                "Gemini Model",
                ["gemini-2.5-flash", "gemini-2.5-pro"],
                index=0 if st.session_state["gemini_model"] == "gemini-2.5-flash" else 1,
            )
            st.caption("API keys & database URI are managed via Secrets.")

        if st.button("Sign Out", use_container_width=True):
            st.session_state["user"] = None
            st.rerun()


if not st.session_state["user"]:
    render_login_view()
    st.stop()

render_sidebar()
# Pass GEMINI_API_KEY, MONGO_URI, and st.session_state["gemini_model"] into your existing scan & log functions.
