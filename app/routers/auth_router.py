from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.security import OAuth2PasswordRequestForm
from sqlalchemy.orm import Session

from app import models, schemas, auth
from app.database import get_db
from app.rate_limit import rate_limit_login

router = APIRouter(prefix="/auth", tags=["auth"])


@router.post("/register", response_model=schemas.UserOut, status_code=status.HTTP_201_CREATED)
def register(payload: schemas.UserCreate, db: Session = Depends(get_db)):
    existing = db.query(models.User).filter(models.User.username == payload.username).first()
    if existing:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Username already taken")

    # First user ever created becomes admin so there's always at least one
    # account able to trigger admin-only endpoints (like the anomaly scan)
    # without needing to hand-edit the database.
    is_first_user = db.query(models.User).count() == 0

    user = models.User(
        username=payload.username,
        hashed_password=auth.hash_password(payload.password),
        is_admin=is_first_user,
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    return user


@router.post("/login", response_model=schemas.Token, dependencies=[Depends(rate_limit_login)])
def login(form_data: OAuth2PasswordRequestForm = Depends(), db: Session = Depends(get_db)):
    user = db.query(models.User).filter(models.User.username == form_data.username).first()
    password_ok, needs_rehash = (
        auth.verify_password_with_upgrade(form_data.password, user.hashed_password)
        if user
        else (False, False)
    )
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
