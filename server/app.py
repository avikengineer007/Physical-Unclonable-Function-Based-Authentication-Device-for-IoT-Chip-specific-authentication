"""FastAPI Authentication Server for PUF-Based IoT Devices."""

from __future__ import annotations

import secrets
import time
from collections import defaultdict
from dataclasses import dataclass, field

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

from crypto.device_auth import verify_signature

app = FastAPI(title="PUF-Based IoT Authentication Server", version="1.0.0")


@dataclass
class DeviceRecord:
    device_id: str
    public_key: bytes
    helper_mac: str
    status: str = "active"  # "active" | "revoked"


@dataclass
class NonceRecord:
    nonce: bytes
    device_id: str
    expires_at: float
    used: bool = False


class ServerState:
    def __init__(self, rate_limit_per_min: int = 30, nonce_ttl_sec: float = 60.0) -> None:
        self.devices: dict[str, DeviceRecord] = {}
        self.nonces: dict[str, NonceRecord] = {}
        self.rate_hits: dict[str, list[float]] = defaultdict(list)
        self.audit_log: list[dict] = []
        self.rate_limit_per_min = rate_limit_per_min
        self.nonce_ttl_sec = nonce_ttl_sec

    def log(self, event: str, device_id: str, detail: str = "") -> None:
        self.audit_log.append(
            {"ts": time.time(), "event": event, "device_id": device_id, "detail": detail}
        )

    def check_rate_limit(self, device_id: str) -> None:
        now = time.time()
        window = [t for t in self.rate_hits[device_id] if now - t < 60.0]
        if len(window) >= self.rate_limit_per_min:
            self.log("rate_limited", device_id)
            raise HTTPException(status_code=429, detail="Rate limit exceeded")
        window.append(now)
        self.rate_hits[device_id] = window


state = ServerState()


class EnrolRequest(BaseModel):
    device_id: str
    public_key_hex: str
    helper_mac_hex: str
    allow_reenrol: bool = False


class RevokeRequest(BaseModel):
    device_id: str


class ChallengeRequest(BaseModel):
    device_id: str


class VerifyRequest(BaseModel):
    device_id: str
    nonce_hex: str
    context: str
    signature_hex: str


@app.post("/enrol")
def enrol_device(req: EnrolRequest):
    existing = state.devices.get(req.device_id)
    if existing and existing.status == "active" and not req.allow_reenrol:
        raise HTTPException(status_code=409, detail="Device already enrolled")
    pub = bytes.fromhex(req.public_key_hex)
    if len(pub) != 32:
        raise HTTPException(status_code=400, detail="Invalid Ed25519 public key length")
    state.devices[req.device_id] = DeviceRecord(
        device_id=req.device_id,
        public_key=pub,
        helper_mac=req.helper_mac_hex,
        status="active",
    )
    state.log("enrol", req.device_id)
    return {"status": "enrolled", "device_id": req.device_id}


@app.post("/revoke")
def revoke_device(req: RevokeRequest):
    rec = state.devices.get(req.device_id)
    if not rec:
        raise HTTPException(status_code=404, detail="Device not found")
    rec.status = "revoked"
    state.log("revoke", req.device_id)
    return {"status": "revoked", "device_id": req.device_id}


@app.post("/challenge")
def issue_challenge(req: ChallengeRequest):
    state.check_rate_limit(req.device_id)
    rec = state.devices.get(req.device_id)
    if not rec:
        state.log("challenge_unknown", req.device_id)
        raise HTTPException(status_code=404, detail="Unknown device")
    if rec.status != "active":
        state.log("challenge_revoked", req.device_id)
        raise HTTPException(status_code=403, detail="Device revoked")
    nonce = secrets.token_bytes(16)
    nonce_hex = nonce.hex()
    state.nonces[nonce_hex] = NonceRecord(
        nonce=nonce,
        device_id=req.device_id,
        expires_at=time.time() + state.nonce_ttl_sec,
    )
    state.log("challenge_issued", req.device_id)
    return {"nonce_hex": nonce_hex, "expires_in": state.nonce_ttl_sec}


@app.post("/verify")
def verify_challenge(req: VerifyRequest):
    rec = state.devices.get(req.device_id)
    if not rec or rec.status != "active":
        state.log("verify_rejected", req.device_id, "unknown_or_revoked")
        raise HTTPException(status_code=403, detail="Device unknown or revoked")

    nrec = state.nonces.get(req.nonce_hex)
    if not nrec or nrec.device_id != req.device_id:
        state.log("verify_rejected", req.device_id, "invalid_nonce")
        raise HTTPException(status_code=401, detail="Invalid nonce")
    if nrec.used:
        state.log("verify_replay", req.device_id)
        raise HTTPException(status_code=401, detail="Nonce already used (replay)")
    if time.time() > nrec.expires_at:
        state.log("verify_expired", req.device_id)
        raise HTTPException(status_code=401, detail="Nonce expired")

    nrec.used = True
    ok = verify_signature(
        rec.public_key,
        bytes.fromhex(req.signature_hex),
        nrec.nonce,
        req.device_id,
        req.context,
    )
    if not ok:
        state.log("verify_bad_sig", req.device_id)
        raise HTTPException(status_code=401, detail="Invalid signature")

    state.log("verify_ok", req.device_id, req.context)
    return {"authenticated": True, "device_id": req.device_id}


@app.get("/audit")
def get_audit():
    return {"events": state.audit_log}
