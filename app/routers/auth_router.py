from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.security import OAuth2PasswordRequestForm
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app import models, schemas, auth
from app.database import get_db
from app.config import settings
from app.rate_limit import rate_limit_login

router = APIRouter(prefix="/auth", tags=["auth"])


@router.post("/register", response_model=schemas.UserOut, status_code=status.HTTP_201_CREATED)
def register(payload: schemas.UserCreate, db: Session = Depends(get_db)):
    existing = db.query(models.User).filter(models.User.username == payload.username).first()
    if existing:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Username already taken")

    # Bootstrap: while the users table is completely empty, the first
    # registered user becomes admin, so a fresh install has an account
    # able to trigger admin-only endpoints (like the anomaly scan)
    # without hand-editing the database. It can never apply again once
    # any user exists. Production installs should create that first
    # admin through a controlled path, then set
    # BOOTSTRAP_FIRST_USER_ADMIN=false and close public registration.
    is_first_user = settings.bootstrap_first_user_admin and db.query(models.User).count() == 0

    user = models.User(
        username=payload.username,
        hashed_password=auth.hash_password(payload.password),
        is_admin=is_first_user,
    )
    db.add(user)
    try:
        db.commit()
    except IntegrityError:
        # Two registrations for the same username raced past the check
        # above; the unique constraint is the real guard.
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="Username already taken"
        )
    db.refresh(user)
    return user


@router.post("/login", response_model=schemas.Token, dependencies=[Depends(rate_limit_login)])
def login(form_data: OAuth2PasswordRequestForm = Depends(), db: Session = Depends(get_db)):
    user = db.query(models.User).filter(models.User.username == form_data.username).first()
    if user:
        password_ok, needs_rehash = auth.verify_password_with_upgrade(
            form_data.password, user.hashed_password
        )
    else:
        auth.verify_dummy_password(form_data.password)
        password_ok, needs_rehash = False, False
    if not user or not password_ok:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect username or password",
            headers={"WWW-Authenticate": "Bearer"},
        )
    if needs_rehash:
        # Transparent migration from legacy passlib/bcrypt hashes.
        user.hashed_password = auth.hash_password(form_data.password)
        db.commit()
    token = auth.create_access_token(subject=user.username)
    return schemas.Token(access_token=token)
