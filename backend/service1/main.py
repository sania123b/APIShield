
from fastapi import FastAPI, Request, Response, HTTPException, Depends
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
from datetime import datetime, timedelta, timezone
from time import perf_counter
from jose import jwt, JWTError
from passlib.context import CryptContext
from prometheus_client import Counter, Histogram, generate_latest, CONTENT_TYPE_LATEST
from pydantic import BaseModel, Field
import os
class OrderRequest(BaseModel):
    product: str = Field(min_length=2, max_length=50)
    quantity: int = Field(gt=0, le=100)
    price: float = Field(gt=0, le=100000)
app = FastAPI(title="APIShield Backend 1")

SECRET_KEY = os.getenv("JWT_SECRET_KEY", "development-only-change-me")
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 30

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="token")

users_db = {
    "admin": {
        "username": "admin",
        "hashed_password": pwd_context.hash("admin123"),
        "role": "admin"
    },
    "user": {
        "username": "user",
        "hashed_password": pwd_context.hash("user123"),
        "role": "user"
    }
}

REQUEST_COUNT = Counter(
    "apishield_http_requests_total",
    "Total HTTP requests",
    ["service", "method", "endpoint", "http_status"]
)

REQUEST_DURATION = Histogram(
    "apishield_http_request_duration_seconds",
    "HTTP request processing duration",
    ["service", "method", "endpoint"]
)

SERVICE_NAME = "backend_1"

def verify_password(plain_password, hashed_password):
    return pwd_context.verify(plain_password, hashed_password)

def create_access_token(data):
    to_encode = data.copy()
    expire = datetime.now(timezone.utc) + timedelta(
        minutes=ACCESS_TOKEN_EXPIRE_MINUTES
    )
    to_encode.update({"exp": expire})
    return jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)

async def get_current_user(token: str = Depends(oauth2_scheme)):
    credentials_exception = HTTPException(
        status_code=401,
        detail="Invalid or expired token",
        headers={"WWW-Authenticate": "Bearer"}
    )

    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        username = payload.get("sub")

        if username is None:
            raise credentials_exception

    except JWTError:
        raise credentials_exception

    user = users_db.get(username)

    if user is None:
        raise credentials_exception

    return user

def get_admin_user(current_user: dict = Depends(get_current_user)):
    if current_user["role"] != "admin":
        raise HTTPException(
            status_code=403,
            detail="Admin access required"
        )
    return current_user

@app.middleware("http")
async def monitor_requests(request: Request, call_next):
    if request.url.path == "/metrics":
        return await call_next(request)

    start_time = perf_counter()
    status_code = 500

    try:
        response = await call_next(request)
        status_code = response.status_code
        return response
    finally:
        duration = perf_counter() - start_time

        REQUEST_COUNT.labels(
            SERVICE_NAME,
            request.method,
            request.url.path,
            str(status_code)
        ).inc()

        REQUEST_DURATION.labels(
            SERVICE_NAME,
            request.method,
            request.url.path
        ).observe(duration)

@app.get("/")
def home():
    return {
        "service": "Backend 1",
        "message": "APIShield service is running",
        "timestamp": datetime.now().isoformat()
    }

@app.get("/health")
def health():
    return {
        "service": "Backend 1",
        "status": "healthy"
    }

@app.post("/token")
def login(form_data: OAuth2PasswordRequestForm = Depends()):
    user = users_db.get(form_data.username)

    if not user or not verify_password(
        form_data.password,
        user["hashed_password"]
    ):
        raise HTTPException(
            status_code=401,
            detail="Incorrect username or password"
        )

    access_token = create_access_token(
        {"sub": user["username"], "role": user["role"]}
    )

    return {
        "access_token": access_token,
        "token_type": "bearer"
    }

@app.get("/api/users")
def get_users(current_user: dict = Depends(get_current_user)):
    return {
        "service": "Backend 1",
        "authenticated_as": current_user["username"],
        "role": current_user["role"],
        "users": [
            {"id": 1, "name": "Ananya"},
            {"id": 2, "name": "Rahul"}
        ]
    }
@app.get("/api/admin")
def admin_dashboard(current_user: dict = Depends(get_admin_user)):
    return {
        "service": "Backend 1",
        "message": "Welcome to the admin dashboard",
        "authenticated_as": current_user["username"],
        "role": current_user["role"]
    }
@app.post("/api/orders")
def create_order(
    order: OrderRequest,
    current_user: dict = Depends(get_current_user)
):
    return {
        "message": "Order request validated successfully",
        "backend": SERVICE_NAME,
        "authenticated_as": current_user["username"],
        "order": order.model_dump()
    }
@app.get("/metrics")
def metrics():
    return Response(
        content=generate_latest(),
        media_type=CONTENT_TYPE_LATEST
    )
