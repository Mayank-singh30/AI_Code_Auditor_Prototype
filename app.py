import streamlit as st
from scanner.audit import audit_code
from scanner.report import summarize

st.set_page_config(page_title="AI Code Auditor", page_icon="🛡️", layout="wide")
st.title("🛡️ AI Code Auditor")
st.caption("A student-built static security checker for AI-generated Python code.")
st.warning("This prototype inspects source code; it does not execute the submitted program. Findings are heuristic and should be manually reviewed.")

SAMPLE = open("samples/vulnerable_demo.py", encoding="utf-8").read()
with st.sidebar:
    st.header("How it works")
    st.markdown("1. Paste Python or upload a `.py` file.\n2. Run Bandit + custom checks.\n3. Verify imported packages against PyPI.\n4. Review findings and suggested fixes.")
    st.markdown("---")
    st.caption("Package checks need internet access. Bandit is optional; custom checks still run if it is unavailable.")

uploaded = st.file_uploader("Upload a Python file", type=["py"])
default_code = SAMPLE
if uploaded:
    try:
        default_code = uploaded.getvalue().decode("utf-8")
    except UnicodeDecodeError:
        st.error("The file must be UTF-8 encoded.")
        st.stop()

code = st.text_area("Or paste Python code here", value=default_code, height=360)
col1, col2 = st.columns([1, 4])
with col1:
    run = st.button("🔍 Audit code", type="primary", use_container_width=True)
with col2:
    st.caption(f"{len(code.splitlines())} lines · {len(code)} characters")

if run:
    if not code.strip():
        st.error("Please paste or upload some Python code.")
        st.stop()
    if len(code) > 200_000:
        st.error("Prototype limit: 200,000 characters per scan.")
        st.stop()
    with st.spinner("Analysing code and checking package names…"):
        findings, packages, meta = audit_code(code)
    summary = summarize(findings)
    st.subheader("Audit summary")
    a, b, c, d = st.columns(4)
    a.metric("Overall grade", summary["grade"])
    b.metric("High", summary["high"])
    c.metric("Medium", summary["medium"])
    d.metric("Low / Info", summary["low"] + summary["info"])
    st.progress(summary["score"] / 100, text=f"Prototype safety score: {summary['score']}/100 (higher is better)")
    st.caption("The grade is a teaching heuristic, not a formal security certification.")

    st.subheader("Security findings")
    if not findings:
        st.success("No findings from the enabled checks. This does not prove the code is secure.")
    for i, f in enumerate(findings, 1):
        sev = f["severity"].upper()
        with st.expander(f"{i}. [{sev}] {f['title']} — line {f['line']}", expanded=(i <= 3)):
            st.write(f["description"])
            if f.get("snippet"):
                st.code(f["snippet"], language="python")
            if f.get("fix"):
                st.markdown(f"**Suggested action:** {f['fix']}")
            st.caption(f"Rule: {f['rule']} · CWE: {f.get('cwe', 'Not mapped')} · Source: {f.get('source', 'Custom')}")
    st.subheader("Dependency / package verification")
    if packages:
        st.dataframe(packages, use_container_width=True, hide_index=True)
    else:
        st.info("No third-party imports were found, or imports could not be parsed.")
    st.subheader("Scan details")
    st.write(meta)
    report = {
        "summary": summary,
        "findings": findings,
        "packages": packages,
        "scan_details": meta,
    }
    import json
    st.download_button("⬇️ Download JSON report", json.dumps(report, indent=2), "audit_report.json", "application/json")
    st.caption("Package-name mapping handles common import/distribution mismatches (for example `cv2` → `opencv-python`). A missing PyPI result means 'not found under this name', not proof of maliciousness.")
