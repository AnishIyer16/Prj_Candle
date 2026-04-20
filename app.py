import json
import subprocess
from typing import Any, Dict, Optional, Tuple

import requests
import streamlit as st


BASE_URL = "https://developer.hdfcsec.com"
APP_USER_AGENT = "InvestRight-Portfolio-Viewer/8.0"
ACCESS_TOKEN_KEYCHAIN_NAME = "BK_ACCESS_TOKEN"


def _run_security(cmd: list[str]) -> Tuple[bool, str]:
    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            check=True,
        )
        return True, result.stdout.strip()
    except subprocess.CalledProcessError as e:
        return False, (e.stderr or e.stdout or str(e)).strip()


def read_keychain_secret(name: str) -> str:
    commands = [
        ["security", "find-generic-password", "-s", name, "-w"],
        ["security", "find-generic-password", "-a", name, "-w"],
        ["security", "find-internet-password", "-s", name, "-w"],
    ]

    last_error = ""
    for cmd in commands:
        ok, output = _run_security(cmd)
        if ok and output:
            return output
        last_error = output

    raise RuntimeError(
        f"Could not read '{name}' from macOS Keychain. "
        f"Make sure it exists in Keychain Access. Last error: {last_error}"
    )


def read_keychain_secret_optional(name: str) -> Optional[str]:
    try:
        return read_keychain_secret(name)
    except Exception:
        return None


def write_keychain_secret(name: str, value: str) -> None:
    cmd = [
        "security",
        "add-generic-password",
        "-a", name,
        "-s", name,
        "-w", value,
        "-U",
    ]
    ok, output = _run_security(cmd)
    if not ok:
        raise RuntimeError(f"Could not write '{name}' to Keychain: {output}")


def delete_keychain_secret(name: str) -> None:
    cmd = ["security", "delete-generic-password", "-s", name]
    _run_security(cmd)


class InvestRightClient:
    def __init__(self, api_key: str, api_secret: str):
        self.api_key = api_key.strip()
        self.api_secret = api_secret.strip()
        self.access_token: Optional[str] = None
        self.token_id: Optional[str] = None
        self.request_token: Optional[str] = None

    def _headers(
        self,
        with_auth: bool = False,
        content_type: str = "application/json",
    ) -> Dict[str, str]:
        headers = {
            "User-Agent": APP_USER_AGENT,
            "Accept": "application/json",
            "Content-Type": content_type,
        }
        if with_auth and self.access_token:
            headers["Authorization"] = self.access_token
        return headers

    @staticmethod
    def _safe_json(resp: requests.Response) -> Dict[str, Any]:
        try:
            parsed = resp.json()
        except Exception:
            parsed = None

        return {
            "status_code": resp.status_code,
            "ok": resp.ok,
            "json": parsed,
            "raw_text": resp.text,
            "headers": dict(resp.headers),
        }

    @staticmethod
    def _find_value(data: Any, possible_keys: set[str]) -> Any:
        if isinstance(data, dict):
            for key, value in data.items():
                if key in possible_keys:
                    return value
                nested = InvestRightClient._find_value(value, possible_keys)
                if nested is not None:
                    return nested
        elif isinstance(data, list):
            for item in data:
                nested = InvestRightClient._find_value(item, possible_keys)
                if nested is not None:
                    return nested
        return None

    def get_token_id(self) -> Dict[str, Any]:
        url = f"{BASE_URL}/oapi/v1/login"
        resp = requests.get(
            url,
            params={"api_key": self.api_key},
            headers=self._headers(),
            timeout=30,
        )
        return self._safe_json(resp)

    def set_token_id_from_response(self, data: Dict[str, Any]) -> None:
        payload = data.get("json") if isinstance(data, dict) else None
        token_id = self._find_value(payload, {"token_id", "tokenId"})
        if not token_id:
            raise RuntimeError(f"token_id not found in response: {data}")
        self.token_id = token_id

    def validate_login_json(self, user_id: str, password: str) -> Dict[str, Any]:
        if not self.token_id:
            raise RuntimeError("token_id missing. Call get_token_id() first.")
        url = f"{BASE_URL}/oapi/v1/login/validate"
        resp = requests.post(
            url,
            params={"api_key": self.api_key, "token_id": self.token_id},
            headers=self._headers(content_type="application/json"),
            json={"username": user_id, "password": password},
            timeout=30,
        )
        return self._safe_json(resp)

    def validate_login_form(self, user_id: str, password: str) -> Dict[str, Any]:
        if not self.token_id:
            raise RuntimeError("token_id missing. Call get_token_id() first.")
        url = f"{BASE_URL}/oapi/v1/login/validate"
        resp = requests.post(
            url,
            params={"api_key": self.api_key, "token_id": self.token_id},
            headers=self._headers(content_type="application/x-www-form-urlencoded"),
            data={"username": user_id, "password": password},
            timeout=30,
        )
        return self._safe_json(resp)

    def validate_2fa(self, otp_or_answer: str) -> Dict[str, Any]:
        if not self.token_id:
            raise RuntimeError("token_id missing. Call get_token_id() first.")
        url = f"{BASE_URL}/oapi/v1/twofa/validate"
        resp = requests.post(
            url,
            params={"api_key": self.api_key, "token_id": self.token_id},
            headers=self._headers(content_type="application/json"),
            json={"answer": otp_or_answer},
            timeout=30,
        )
        data = self._safe_json(resp)
        if data.get("ok"):
            payload = data.get("json")
            request_token = self._find_value(payload, {"requestToken", "request_token"})
            if request_token:
                self.request_token = request_token
        return data

    def authorize(self, consent: bool = True) -> Dict[str, Any]:
        if not self.token_id:
            raise RuntimeError("token_id missing.")
        if not self.request_token:
            raise RuntimeError("request_token missing after 2FA.")

        attempts = []
        variants = [
            {
                "label": "authorize_params_snake",
                "url": f"{BASE_URL}/oapi/v1/authorize",
                "params": {
                    "api_key": self.api_key,
                    "token_id": self.token_id,
                    "consent": str(consent).lower(),
                    "request_token": self.request_token,
                },
                "json": None,
            },
            {
                "label": "authorize_params_camel",
                "url": f"{BASE_URL}/oapi/v1/authorize",
                "params": {
                    "api_key": self.api_key,
                    "token_id": self.token_id,
                    "consent": str(consent).lower(),
                    "requestToken": self.request_token,
                },
                "json": None,
            },
            {
                "label": "authorize_json_snake",
                "url": f"{BASE_URL}/oapi/v1/authorize",
                "params": {
                    "api_key": self.api_key,
                    "token_id": self.token_id,
                },
                "json": {
                    "consent": str(consent).lower(),
                    "request_token": self.request_token,
                },
            },
            {
                "label": "authorize_json_camel",
                "url": f"{BASE_URL}/oapi/v1/authorize",
                "params": {
                    "api_key": self.api_key,
                    "token_id": self.token_id,
                },
                "json": {
                    "consent": str(consent).lower(),
                    "requestToken": self.request_token,
                },
            },
            {
                "label": "authorise_params_snake",
                "url": f"{BASE_URL}/oapi/v1/authorise",
                "params": {
                    "api_key": self.api_key,
                    "token_id": self.token_id,
                    "consent": str(consent).lower(),
                    "request_token": self.request_token,
                },
                "json": None,
            },
            {
                "label": "authorise_json_camel",
                "url": f"{BASE_URL}/oapi/v1/authorise",
                "params": {
                    "api_key": self.api_key,
                    "token_id": self.token_id,
                },
                "json": {
                    "consent": str(consent).lower(),
                    "requestToken": self.request_token,
                },
            },
        ]

        for variant in variants:
            resp = requests.post(
                variant["url"],
                params=variant["params"],
                json=variant["json"],
                headers=self._headers(content_type="application/json"),
                timeout=30,
            )
            data = self._safe_json(resp)
            attempts.append({"variant": variant["label"], "response": data})

            if data.get("ok"):
                payload = data.get("json")
                maybe_request_token = self._find_value(payload, {"requestToken", "request_token"})
                if maybe_request_token:
                    self.request_token = maybe_request_token
                return {
                    "ok": True,
                    "variant": variant["label"],
                    "response": data,
                    "attempts": attempts,
                }

        return {
            "ok": False,
            "error": "All authorize variants failed",
            "attempts": attempts,
        }

    def fetch_access_token(self) -> Dict[str, Any]:
        if not self.request_token:
            raise RuntimeError("request_token missing. Complete authorize first.")

        attempts = []
        variants = [
            {
                "label": "params_snake_body_secret",
                "params": {"api_key": self.api_key, "request_token": self.request_token},
                "json": {"api_secret": self.api_secret},
            },
            {
                "label": "params_camel_body_secret",
                "params": {"api_key": self.api_key, "requestToken": self.request_token},
                "json": {"api_secret": self.api_secret},
            },
            {
                "label": "params_snake_param_secret",
                "params": {
                    "api_key": self.api_key,
                    "request_token": self.request_token,
                    "api_secret": self.api_secret,
                },
                "json": None,
            },
            {
                "label": "params_camel_param_secret",
                "params": {
                    "api_key": self.api_key,
                    "requestToken": self.request_token,
                    "api_secret": self.api_secret,
                },
                "json": None,
            },
        ]

        url = f"{BASE_URL}/oapi/v1/access-token"
        for variant in variants:
            resp = requests.post(
                url,
                params=variant["params"],
                json=variant["json"],
                headers=self._headers(content_type="application/json"),
                timeout=30,
            )
            data = self._safe_json(resp)
            attempts.append({"variant": variant["label"], "response": data})

            if data.get("ok"):
                payload = data.get("json")
                access_token = self._find_value(payload, {"access_token", "accessToken"})
                if access_token:
                    self.access_token = access_token
                return {
                    "ok": True,
                    "variant": variant["label"],
                    "response": data,
                    "attempts": attempts,
                }

        return {
            "ok": False,
            "error": "All access-token variants failed",
            "attempts": attempts,
        }

    def get_user_profile(self) -> Dict[str, Any]:
        if not self.access_token:
            raise RuntimeError("Not authenticated. Fetch access token first.")
        url = f"{BASE_URL}/oapi/v3/user/profile"
        resp = requests.post(
            url,
            params={"api_key": self.api_key},
            headers=self._headers(with_auth=True, content_type="application/json"),
            timeout=30,
        )
        return self._safe_json(resp)

    def get_overall_positions(self) -> Dict[str, Any]:
        if not self.access_token:
            raise RuntimeError("Not authenticated. Fetch access token first.")
        url = f"{BASE_URL}/oapi/v1/portfolio/cumulative-positions"
        resp = requests.get(
            url,
            params={"api_key": self.api_key},
            headers=self._headers(with_auth=True, content_type="application/json"),
            timeout=30,
        )
        return self._safe_json(resp)

    def validate_saved_access_token(self, access_token: str) -> Tuple[bool, Dict[str, Any]]:
        self.access_token = access_token
        data = self.get_user_profile()
        if data.get("ok"):
            return True, data
        self.access_token = None
        return False, data


def extract_portfolio_rows(portfolio_data: Dict[str, Any]):
    payload = portfolio_data.get("json") if isinstance(portfolio_data, dict) else None
    if not isinstance(payload, dict):
        return None

    for key in ["data", "positions", "portfolio", "holdings", "result"]:
        value = payload.get(key)
        if isinstance(value, list):
            return value
        if isinstance(value, dict):
            for _, subval in value.items():
                if isinstance(subval, list):
                    return subval
    return None


def init_session_state():
    defaults = {
        "view": "credentials",
        "debug": {},
        "client": None,
        "profile_data": None,
        "portfolio_data": None,
        "login_message": "",
        "used_saved_token": False,
    }
    for key, value in defaults.items():
        if key not in st.session_state:
            st.session_state[key] = value


def reset_flow(clear_saved_token: bool = False):
    st.session_state.view = "credentials"
    st.session_state.debug = {}
    st.session_state.client = None
    st.session_state.profile_data = None
    st.session_state.portfolio_data = None
    st.session_state.login_message = ""
    st.session_state.used_saved_token = False
    if clear_saved_token:
        delete_keychain_secret(ACCESS_TOKEN_KEYCHAIN_NAME)


def require_ok(step_name: str, response: Dict[str, Any]) -> None:
    if not response.get("ok"):
        raise RuntimeError(f"{step_name} failed: {response}")


def start_credentials_step(user_id: str, password: str, login_mode: str):
    api_key = read_keychain_secret("BK_API_KEY")
    api_secret = read_keychain_secret("BK_API_SECRET")

    client = InvestRightClient(api_key=api_key, api_secret=api_secret)
    debug: Dict[str, Any] = {}

    saved_token = read_keychain_secret_optional(ACCESS_TOKEN_KEYCHAIN_NAME)
    if saved_token:
        ok, profile_or_error = client.validate_saved_access_token(saved_token)
        debug["saved_token_check"] = profile_or_error
        if ok:
            st.session_state.client = client
            st.session_state.debug = debug
            st.session_state.used_saved_token = True
            load_account_data()
            st.session_state.view = "account"
            return

        delete_keychain_secret(ACCESS_TOKEN_KEYCHAIN_NAME)

    debug["login_request_meta"] = {
        "username_length": len(user_id),
        "username_has_outer_spaces": user_id != user_id.strip(),
        "password_length": len(password),
        "password_has_outer_spaces": password != password.strip(),
        "login_mode": login_mode,
    }

    debug["token_id"] = client.get_token_id()
    require_ok("Token ID fetch", debug["token_id"])
    client.set_token_id_from_response(debug["token_id"])

    cleaned_user_id = user_id.strip()
    if login_mode == "json":
        debug["login_validate"] = client.validate_login_json(
            user_id=cleaned_user_id,
            password=password,
        )
    elif login_mode == "form":
        debug["login_validate"] = client.validate_login_form(
            user_id=cleaned_user_id,
            password=password,
        )
    else:
        debug["login_validate_json"] = client.validate_login_json(
            user_id=cleaned_user_id,
            password=password,
        )
        if debug["login_validate_json"].get("ok"):
            debug["login_validate"] = debug["login_validate_json"]
        else:
            debug["login_validate_form"] = client.validate_login_form(
                user_id=cleaned_user_id,
                password=password,
            )
            debug["login_validate"] = debug["login_validate_form"]

    st.session_state.client = client
    st.session_state.debug = debug

    if not debug["login_validate"].get("ok"):
        raise RuntimeError(f"Login validation failed: {debug['login_validate']}")

    st.session_state.login_message = "User ID and password verified. Enter the OTP / 2FA code on the next screen."
    st.session_state.view = "otp"


def complete_otp_step(otp: str):
    client: InvestRightClient = st.session_state.client
    if not client:
        raise RuntimeError("No login session found. Start with the credentials screen.")

    debug = st.session_state.debug
    debug["twofa_validate"] = client.validate_2fa(otp_or_answer=otp)
    require_ok("2FA validation", debug["twofa_validate"])

    if not client.request_token:
        raise RuntimeError(f"request_token not found after 2FA: {debug['twofa_validate']}")

    debug["authorize"] = client.authorize(consent=True)
    require_ok("Authorize", debug["authorize"])

    debug["access_token"] = client.fetch_access_token()
    require_ok("Access token fetch", debug["access_token"])

    if not client.access_token:
        raise RuntimeError(f"access_token not found in response: {debug['access_token']}")

    write_keychain_secret(ACCESS_TOKEN_KEYCHAIN_NAME, client.access_token)

    st.session_state.client = client
    st.session_state.debug = debug
    load_account_data()
    st.session_state.view = "account"


def load_account_data():
    client: InvestRightClient = st.session_state.client
    if not client:
        raise RuntimeError("No authenticated client available.")
    st.session_state.profile_data = client.get_user_profile()
    st.session_state.portfolio_data = client.get_overall_positions()


st.set_page_config(page_title="InvestRight Portfolio Viewer", layout="wide")
init_session_state()

st.title("InvestRight Portfolio Viewer")
st.caption("Build 8.0 — authorize and access-token variants enabled.")

show_debug = st.checkbox("Show raw API responses", value=True)

login_mode = st.selectbox(
    "Step 1 request format",
    options=["auto", "json", "form"],
    index=0,
    help="Auto tries JSON first, then form-data if JSON fails.",
)

with st.expander("Expected macOS Keychain item names", expanded=False):
    st.code(
        "BK_API_KEY\nBK_API_SECRET\nBK_ACCESS_TOKEN  # written automatically after successful login",
        language="text",
    )

if st.session_state.view == "credentials":
    st.subheader("Step 1: User ID and password")
    user_id = st.text_input("User ID", key="credentials_user_id")
    password = st.text_input("Password", type="password", key="credentials_password")

    col1, col2 = st.columns([1, 1])
    with col1:
        if st.button("Continue", type="primary"):
            try:
                with st.spinner("Verifying credentials..."):
                    start_credentials_step(user_id=user_id, password=password, login_mode=login_mode)
                if st.session_state.view == "account":
                    st.success("Connected using saved access token.")
                else:
                    st.success(st.session_state.login_message)
                st.rerun()
            except Exception as e:
                st.error(str(e))
    with col2:
        if st.button("Clear saved token"):
            reset_flow(clear_saved_token=True)
            st.success("Saved access token removed from Keychain.")

elif st.session_state.view == "otp":
    st.subheader("Step 2: OTP / 2FA")
    st.info(st.session_state.login_message or "Enter the OTP / 2FA code to continue.")
    otp = st.text_input("OTP / 2FA Code", type="password", key="otp_code")

    col1, col2 = st.columns([1, 1])
    with col1:
        if st.button("Verify OTP and connect", type="primary"):
            try:
                with st.spinner("Completing authentication..."):
                    complete_otp_step(otp=otp)
                st.success("Authentication complete.")
                st.rerun()
            except Exception as e:
                st.error(str(e))
    with col2:
        if st.button("Back to credentials"):
            st.session_state.view = "credentials"
            st.rerun()

elif st.session_state.view == "account":
    if st.session_state.used_saved_token:
        st.success("Connected using saved access token.")
    else:
        st.success("Connected successfully. Access token saved to Keychain.")

    st.subheader("User Profile")
    if st.session_state.profile_data is not None:
        st.json(st.session_state.profile_data, expanded=False)

    st.subheader("Portfolio / Overall Positions")
    if st.session_state.portfolio_data is not None:
        rows = extract_portfolio_rows(st.session_state.portfolio_data)
        if rows:
            st.dataframe(rows, use_container_width=True)
        else:
            st.json(st.session_state.portfolio_data, expanded=False)

    col1, col2 = st.columns([1, 1])
    with col1:
        if st.button("Log in again"):
            reset_flow(clear_saved_token=False)
            st.rerun()
    with col2:
        if st.button("Clear saved token and restart"):
            reset_flow(clear_saved_token=True)
            st.rerun()

if show_debug and st.session_state.debug:
    st.markdown("---")
    st.subheader("Debug / Raw Responses")
    st.code(json.dumps(st.session_state.debug, indent=2), language="json")
    st.download_button(
        label="Download Debug JSON",
        data=json.dumps(st.session_state.debug, indent=2),
        file_name="debug.json",
        mime="application/json",
    )

st.markdown("---")
st.markdown("Run locally with:")
st.code("pip install streamlit requests\nstreamlit run new_app.py", language="bash")
