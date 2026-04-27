from datetime import UTC, datetime, timedelta

from jose import JWTError, jwt
from passlib.context import CryptContext

from app.auth.schemas import TokenPayload, UserRoleName
from app.core.config import get_settings


pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")


ROLE_BY_AUTHORITY = {
    0: UserRoleName.admin,
    1: UserRoleName.operator,
    2: UserRoleName.observer,
}


def map_authority_to_role(authority: int | None) -> UserRoleName:
    return ROLE_BY_AUTHORITY.get(authority, UserRoleName.observer)


def verify_password(plain_password: str, stored_password: str) -> bool:
    try:
        return pwd_context.verify(plain_password, stored_password)
    except Exception:
        # Existing external DB may contain plain demo passwords during MVP.
        return plain_password == stored_password


def create_access_token(user_id: int, role: UserRoleName) -> str:
    settings = get_settings()
    expires_at = datetime.now(UTC) + timedelta(
        minutes=settings.access_token_expire_minutes
    )
    payload = {
        "sub": str(user_id),
        "role": role.value,
        "exp": expires_at,
    }
    return jwt.encode(payload, settings.jwt_secret_key, algorithm=settings.jwt_algorithm)


def decode_access_token(token: str) -> TokenPayload | None:
    settings = get_settings()
    try:
        payload = jwt.decode(
            token,
            settings.jwt_secret_key,
            algorithms=[settings.jwt_algorithm],
        )
        return TokenPayload(sub=str(payload["sub"]), role=payload["role"])
    except (JWTError, KeyError, ValueError):
        return None
