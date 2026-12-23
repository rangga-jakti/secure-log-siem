import base64
import hashlib
import hmac
from datetime import datetime, timedelta, timezone
from typing import Optional

from fastapi import Depends, HTTPException, status, Header
from fastapi.security import OAuth2PasswordBearer
import bcrypt
import jwt
from jwt import PyJWTError
from sqlalchemy.orm import Session

from app.config import settings
from app.database import get_db
from app import models

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/auth/login")


def _prehash(password: str) -> bytes:
    """SHA-256 + base64 keeps passwords within bcrypt's 72-byte input limit."""
    digest = hashlib.sha256(password.encode("utf-8")).digest()
    return base64.b64encode(digest)


def hash_password(password: str) -> str:
    return bcrypt.hashpw(_prehash(password), bcrypt.gensalt()).decode("utf-8")


_dummy_hash: Optional[str] = None


def verify_dummy_password(plain: str) -> None:
    """Spend the same bcrypt time as a real verification.

    Login calls this when the username does not exist, so response
    timing does not reveal which usernames are registered.
    """
    global _dummy_hash
    if _dummy_hash is None:
        _dummy_hash = hash_password("dummy-password-for-timing-only")
    verify_password(plain, _dummy_hash)


def verify_password(plain: str, hashed: str) -> bool:
    ok, _needs_rehash = verify_password_with_upgrade(plain, hashed)
    return ok


def verify_password_with_upgrade(plain: str, hashed: str) -> tuple[bool, bool]:
    """
    Verify a password, returning (ok, needs_rehash).

    Hashes created before the passlib removal are plain bcrypt hashes of the
    raw password (passlib's bcrypt scheme). Those still verify here through
    the legacy branch, and needs_rehash tells the caller to store a fresh
    hash so accounts migrate transparently on their next successful login.
    """
    try:
        encoded = hashed.encode("utf-8")
    except AttributeError:
        return False, False
    try:
        if bcrypt.checkpw(_prehash(plain), encoded):
            return True, False
    except (ValueError, TypeError):
        return False, False
    # Legacy passlib/bcrypt hash of the raw password. bcrypt only ever used
    # the first 72 bytes, so match that for old hashes.
    try:
        if bcrypt.checkpw(plain.encode("utf-8")[:72], encoded):
            return True, True
    except (ValueError, TypeError):
        return False, False
    return False, False


def create_access_token(subject: str, expires_minutes: Optional[int] = None) -> str:
    expire = datetime.now(timezone.utc) + timedelta(
        minutes=expires_minutes or settings.access_token_expire_minutes
    )
    to_encode = {"sub": subject, "exp": expire}
    return jwt.encode(to_encode, settings.secret_key, algorithm=settings.jwt_algorithm)


def get_current_user(
    token: str = Depends(oauth2_scheme), db: Session = Depends(get_db)
) -> models.User:
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )
    try:
        payload = jwt.decode(token, settings.secret_key, algorithms=[settings.jwt_algorithm])
        username: str = payload.get("sub")
        if username is None:
            raise credentials_exception
    except PyJWTError:
        raise credentials_exception

    user = db.query(models.User).filter(models.User.username == username).first()
    if user is None:
        raise credentials_exception
    return user


def require_admin(user: models.User = Depends(get_current_user)) -> models.User:
    if not user.is_admin:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Admin only")
    return user


def verify_ingest_key(x_api_key: str = Header(...)) -> None:
    """
    Log-shipping agents authenticate with a static header, not a JWT: they're
    machines with no login flow. Compared in constant time so the key cannot
    be guessed byte by byte from response timing.
    """
    if not hmac.compare_digest(x_api_key, settings.ingest_api_key):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid API key")
