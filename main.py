from fastapi import FastAPI, HTTPException, Depends, Security
from fastapi.security import HTTPBearer
from supabase import create_client, Client
from dotenv import load_dotenv
import os
import jwt

# --- Load environment variables ---
load_dotenv()

SUPABASE_URL = os.getenv("SUPABASE_URL")
SUPABASE_SERVICE_ROLE_KEY = os.getenv("SUPABASE_SERVICE_ROLE_KEY")

if not SUPABASE_URL or not SUPABASE_SERVICE_ROLE_KEY:
    raise RuntimeError(
        "Missing SUPABASE_URL or SUPABASE_SERVICE_ROLE_KEY in .env")

# --- Initialize Supabase client ---
supabase: Client = create_client(SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY)

# --- Initialize FastAPI app ---
app = FastAPI(title="FastAPI + Supabase Auth Demo", version="1.0")

# --- Security setup for Swagger /docs ---
security = HTTPBearer()


# --- Authentication dependency ---
def get_current_user(credentials=Security(security)):
    """
    Extracts and decodes JWT token from Authorization header.
    Enables the 'Authorize' button in Swagger UI.
    """
    try:
        token = credentials.credentials  # Extract Bearer token
        payload = jwt.decode(token, options={"verify_signature": False})
        return payload
    except Exception as e:
        raise HTTPException(
            status_code=401, detail=f"Invalid or missing token: {str(e)}")


# --- Routes ---

@app.get("/")
def home():
    return {"message": "FastAPI + Supabase connected!"}


@app.post("/signup")
def signup(email: str, password: str):
    """
    Registers a new user in Supabase and returns their session token.
    Also creates a profile record with default 'free' plan.
    """
    res = supabase.auth.sign_up({"email": email, "password": password})
    if not res.user:
        raise HTTPException(status_code=400, detail=str(res))

    # Create profile row
    user_id = res.user.id
    email = res.user.email
    supabase.table("profiles").insert(
        {"id": user_id, "email": email, "plan": "free"}).execute()

    return {"user": res.user, "session": res.session}


@app.post("/signin")
def signin(email: str, password: str):
    """
    Logs in an existing user and returns an access token.
    """
    try:
        res = supabase.auth.sign_in_with_password(
            {"email": email, "password": password})
        return {"access_token": res.session.access_token, "user": res.user}
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))


@app.get("/me")
def read_me(user=Depends(get_current_user)):
    """
    Returns details of the currently authenticated user.
    Works after clicking 'Authorize' in Swagger and pasting Bearer token.
    """
    return {"user": user}


@app.get("/subscription")
def get_subscription(user=Depends(get_current_user)):
    """Show message based on user's subscription tier"""
    user_id = user.get("sub") or user.get("id")

    res = supabase.table("profiles").select("plan").eq("id", user_id).execute()
    if not res.data:
        raise HTTPException(status_code=404, detail="Profile not found")

    plan = res.data[0]["plan"]

    messages = {
        "free": "🆓 You’re on the Free Plan. Enjoy basic access!",
        "basic": "⚙️ You’re on the Basic Plan. You get standard features.",
        "premium": "💎 You’re on the Premium Plan. Enjoy all features!"
    }

    return {"plan": plan, "message": messages.get(plan, "Unknown plan")}
