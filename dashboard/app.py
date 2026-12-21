from pathlib import Path
import os
import subprocess
import streamlit as st

# QuantumVault paths
HOME = Path.home()
ROOT = HOME / "QuantumVault"
STORAGE = HOME / ".local/share/quantumvault/files"
KEYS = HOME / ".local/share/quantumvault/keys"
MOUNT = Path("/tmp/quantumvault_mount")
FILESYSTEM = ROOT / "filesystem"

st.set_page_config(
    page_title="QuantumVault Security Center",
    page_icon="🔐",
    layout="wide"
)

# Dark cybersecurity theme
st.markdown("""
<style>
.stApp {
    background: #0b1120;
    color: #e5e7eb;
}
[data-testid="stSidebar"] {
    background: #111827;
}
h1, h2, h3 {
    color: #e5e7eb;
}
.metric-card {
    background: #172033;
    border: 1px solid #293750;
    border-radius: 12px;
    padding: 18px;
    min-height: 110px;
}
.metric-label {
    color: #9ca3af;
    font-size: 14px;
}
.metric-value {
    color: #38bdf8;
    font-size: 25px;
    font-weight: 700;
    margin-top: 8px;
}
.small-note {
    color: #9ca3af;
    font-size: 13px;
}
</style>
""", unsafe_allow_html=True)


def metric_card(label, value):
    st.markdown(
        f"""
        <div class="metric-card">
            <div class="metric-label">{label}</div>
            <div class="metric-value">{value}</div>
        </div>
        """,
        unsafe_allow_html=True
    )


def get_encrypted_files():
    if not STORAGE.exists():
        return []

    return sorted(STORAGE.glob("*.qv"))


def decode_filename(path):
    try:
        encoded_name = path.name[:-3]
        return bytes.fromhex(encoded_name).decode("utf-8")
    except (ValueError, UnicodeDecodeError):
        return path.name


def run_rust_test(test_name):
    try:
        result = subprocess.run(
            ["cargo", "test", test_name, "--", "--nocapture"],
            cwd=FILESYSTEM,
            capture_output=True,
            text=True,
            timeout=180
        )
        return result.returncode, result.stdout + result.stderr
    except subprocess.TimeoutExpired:
        return 124, "Test timed out after 180 seconds."
    except Exception as error:
        return 1, str(error)


# Sidebar
st.sidebar.title("🔐 QuantumVault")
st.sidebar.caption("Post-Quantum Secure File Storage")
page = st.sidebar.radio(
    "Navigation",
    ["Overview", "Encrypted Files", "Signature Tests", "About"]
)

st.sidebar.divider()
st.sidebar.caption("Rust + C + Linux FUSE")
st.sidebar.caption("ML-KEM-768 | ML-DSA-65")

# Read current system information
encrypted_files = get_encrypted_files()
mount_active = os.path.ismount(MOUNT)

kem_key = KEYS / "mlkem768.qvkey"
dsa_key = KEYS / "mldsa65.qvkey"

kem_available = kem_key.is_file()
dsa_available = dsa_key.is_file()

qvault_files = []
for file in encrypted_files:
    try:
        with file.open("rb") as handle:
            header = handle.read(8)
        if header == b"QVAULT02":
            qvault_files.append(file)
    except OSError:
        pass

# Header
st.title("🔐 QuantumVault Security Center")
st.caption("Post-quantum encrypted storage and file integrity monitoring")
st.divider()

if page == "Overview":
    st.subheader("System Overview")

    col1, col2, col3, col4 = st.columns(4)

    with col1:
        metric_card("Encrypted Files", len(encrypted_files))
    with col2:
        metric_card("QVAULT02 Containers", len(qvault_files))
    with col3:
        metric_card("FUSE Mount", "Active" if mount_active else "Inactive")
    with col4:
        metric_card("Key Files", f"{int(kem_available) + int(dsa_available)}/2")

    st.subheader("Cryptographic Components")

    c1, c2 = st.columns(2)

    with c1:
        st.markdown("### ML-KEM-768")
        if kem_available:
            st.success("Key file available")
        else:
            st.warning("Key file not found")
        st.caption("Post-quantum key encapsulation component.")

    with c2:
        st.markdown("### ML-DSA-65")
        if dsa_available:
            st.success("Signing key file available")
        else:
            st.warning("Signing key file not found")
        st.caption("Post-quantum digital signature component.")

    st.subheader("Filesystem Status")

    if mount_active:
        st.success(f"QuantumVault is mounted at {MOUNT}")
    else:
        st.warning("QuantumVault FUSE mount is currently inactive.")

    if STORAGE.exists():
        st.info(f"Encrypted storage directory: {STORAGE}")
    else:
        st.warning("Encrypted storage directory not found.")

    st.markdown(
        '<p class="small-note">Key availability indicates that key files '
        'exist. It does not independently validate their contents.</p>',
        unsafe_allow_html=True
    )


elif page == "Encrypted Files":
    st.subheader("Encrypted File Explorer")
    st.caption("Files stored in QuantumVault's encrypted backend.")

    if not encrypted_files:
        st.info("No encrypted .qv files found.")
    else:
        st.write(f"Found **{len(encrypted_files)}** encrypted container(s).")

        for file in encrypted_files:
            try:
                with file.open("rb") as handle:
                    header = handle.read(8)
                size = file.stat().st_size
                valid_header = header == b"QVAULT02"

                with st.expander(decode_filename(file)):
                    st.write(f"**Backend file:** `{file.name}`")
                    st.write(f"**Size:** {size:,} bytes")
                    st.write(f"**Header:** `{header.decode('ascii', errors='replace')}`")

                    if valid_header:
                        st.success("QVAULT02 container header detected.")
                    else:
                        st.warning("Expected QVAULT02 header not detected.")

            except OSError as error:
                st.error(f"Unable to read {file.name}: {error}")

    st.caption(
        "The QVAULT02 header identifies the container format. "
        "It does not by itself prove successful decryption or signature validity."
    )


elif page == "Signature Tests":
    st.subheader("ML-DSA-65 Digital Signature Tests")

    st.info(
        "These buttons run the existing Rust filesystem tests. "
        "They demonstrate the test cases; they do not independently verify "
        "a selected stored .qv file."
    )

    tests = {
        "Valid signature": "valid_signed_file_is_verified",
        "Modified content rejection": "modified_content_is_rejected",
        "Modified signature rejection": "modified_signature_is_rejected",
        "Renamed file rejection": "renamed_signed_file_is_rejected",
    }

    for label, test_name in tests.items():
        st.markdown(f"### {label}")

        if st.button(f"Run: {label}", key=test_name):
            with st.spinner("Running Rust test..."):
                return_code, output = run_rust_test(test_name)

            if return_code == 0:
                st.success("Test passed.")
            else:
                st.error(f"Test failed (exit code {return_code}).")

            st.code(output[-10000:] or "No output returned.", language="text")

    st.caption("Tests are executed from the existing filesystem Rust project.")


elif page == "About":
    st.subheader("About QuantumVault")

    st.write(
        "QuantumVault is a post-quantum secure file storage project "
        "using Rust, C, Linux FUSE and hybrid cryptographic components."
    )

    st.markdown("""
    **Core components**

    - ML-KEM-768: post-quantum key encapsulation.
    - HKDF-SHA256: key derivation.
    - AES-256-GCM: authenticated encryption.
    - ML-DSA-65: digital signatures.
    - Linux FUSE: transparent encrypted filesystem.
    - Secure memory handling: memory locking and secret cleanup.
    """)

    st.caption("Dashboard is an optional interface. The Rust filesystem remains independent.")

st.divider()
st.caption("QuantumVault | Security Demonstration Dashboard")
