"""
Blissful Abodes Hotel Booking System
Single-file Flask Backend with Amazon DynamoDB, Amazon SNS, and Local Demo Mode.

Security Model:
- Never hardcodes AWS credentials or secret keys.
- Uses Boto3's default credential provider chain (EC2 IAM Instance Profile in production).
- Environment variables contain only non-secret configuration (region, table names, SNS ARN, mode).
- Role-based access control (guest / staff / admin) is enforced server-side from DynamoDB / store.
"""

from __future__ import annotations

import csv
import io
import json
import logging
import os
import re
import secrets
import threading
import uuid
from datetime import date, datetime, timedelta, timezone
from decimal import Decimal
from functools import wraps
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from flask import (
    Flask,
    Response,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from werkzeug.security import check_password_hash, generate_password_hash

# Optional .env support for local non-secret configuration
try:
    from dotenv import load_dotenv

    load_dotenv()
except ImportError:
    pass

# AWS SDK (Boto3) - always imported cleanly for AWS readiness
import boto3
from boto3.dynamodb.conditions import Key
from botocore.config import Config as BotoConfig
from botocore.exceptions import (
    BotoCoreError,
    ClientError,
    NoCredentialsError,
    PartialCredentialsError,
)


# -----------------------------------------------------------------------------
# Configuration & Logging
# -----------------------------------------------------------------------------

BASE_DIR = Path(__file__).resolve().parent
INSTANCE_DIR = BASE_DIR / "instance"
INSTANCE_DIR.mkdir(parents=True, exist_ok=True)
LOCAL_DATA_FILE = INSTANCE_DIR / "demo_data.json"

logging.basicConfig(
    level=os.getenv("LOG_LEVEL", "INFO").upper(),
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("blissful_abodes")

APP_MODE = os.getenv("APP_MODE", "local").strip().lower()
if APP_MODE not in {"local", "aws"}:
    logger.warning("Invalid APP_MODE '%s'; defaulting to 'local'.", APP_MODE)
    APP_MODE = "local"

AWS_REGION = os.getenv("AWS_REGION", os.getenv("AWS_DEFAULT_REGION", "us-east-1")).strip()
SNS_TOPIC_ARN = os.getenv("SNS_TOPIC_ARN", "").strip()

TABLE_NAMES = {
    "users": os.getenv("DYNAMODB_USERS_TABLE", "BlissfulAbodes_Users").strip(),
    "rooms": os.getenv("DYNAMODB_ROOMS_TABLE", "BlissfulAbodes_Rooms").strip(),
    "bookings": os.getenv("DYNAMODB_BOOKINGS_TABLE", "BlissfulAbodes_Bookings").strip(),
    "notifications": os.getenv("DYNAMODB_NOTIFICATIONS_TABLE", "BlissfulAbodes_Notifications").strip(),
    "audit_logs": os.getenv("DYNAMODB_AUDIT_LOGS_TABLE", "BlissfulAbodes_AuditLogs").strip(),
}

try:
    HOTEL_TAX_RATE = max(0.0, min(0.5, float(os.getenv("HOTEL_TAX_RATE", "0.12"))))
except ValueError:
    HOTEL_TAX_RATE = 0.12

HOTEL_CURRENCY = os.getenv("HOTEL_CURRENCY", "INR").strip().upper()
CURRENCY_SYMBOL = {"INR": "₹", "USD": "$", "EUR": "€", "GBP": "£"}.get(HOTEL_CURRENCY, "₹")

VALID_ROLES = ("guest", "staff", "admin")
VALID_USER_STATUSES = ("active", "inactive")
VALID_ROOM_TYPES = (
    "Standard",
    "Deluxe",
    "Executive Suite",
    "Family Villa",
    "Presidential Suite",
)
VALID_ROOM_STATUSES = ("available", "occupied", "housekeeping", "maintenance")
VALID_BOOKING_STATUSES = ("confirmed", "checked_in", "checked_out", "cancelled")
VALID_PAYMENT_STATUSES = ("paid", "pending", "refunded")
ACTIVE_BOOKING_STATUSES = ("confirmed", "checked_in")

ALLOWED_AMENITIES = [
    "High-Speed Wi-Fi",
    "King Bed",
    "Twin Beds",
    "Rain Shower",
    "Soaking Tub",
    "Private Balcony",
    "Garden View",
    "City Skyline View",
    "Mini Bar",
    "Espresso Machine",
    "Smart TV",
    "Work Desk",
    "Butler Service",
    "Private Pool",
    "Breakfast Included",
    "Airport Transfer",
    "Family Lounge",
    "In-Room Safe",
]

ROOM_TYPE_DEFAULT_IMAGES = {
    "Standard": "/static/images/room-standard.jpg",
    "Deluxe": "/static/images/room-deluxe.jpg",
    "Executive Suite": "/static/images/room-executive.jpg",
    "Family Villa": "/static/images/room-villa.jpg",
    "Presidential Suite": "/static/images/room-presidential.jpg",
}

app = Flask(__name__, instance_path=str(INSTANCE_DIR))
app.config["SECRET_KEY"] = os.getenv("FLASK_SECRET_KEY") or secrets.token_hex(32)
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = os.getenv("SESSION_COOKIE_SECURE", "false").lower() == "true"
app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(hours=12)
app.config["JSON_SORT_KEYS"] = False


# -----------------------------------------------------------------------------
# Exceptions & Helper Utilities
# -----------------------------------------------------------------------------

class AppError(Exception):
    def __init__(self, message: str, status_code: int = 400):
        super().__init__(message)
        self.message = message
        self.status_code = status_code


class DataStoreError(AppError):
    def __init__(self, message: str, status_code: int = 503):
        super().__init__(message, status_code)


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def today_iso() -> str:
    return date.today().isoformat()


def parse_iso_date(value: Optional[str], field_name: str = "date") -> date:
    if not value or not isinstance(value, str):
        raise AppError(f"Please provide a valid {field_name} (YYYY-MM-DD).", 400)
    try:
        return datetime.strptime(value.strip(), "%Y-%m-%d").date()
    except ValueError as exc:
        raise AppError(f"Invalid {field_name} format. Use YYYY-MM-DD.", 400) from exc


def validate_email(email: str) -> str:
    cleaned = (email or "").strip().lower()
    if not cleaned or not re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", cleaned):
        raise AppError("Please enter a valid email address.", 400)
    return cleaned


def validate_phone(phone: str) -> str:
    cleaned = (phone or "").strip()
    digits = re.sub(r"\D", "", cleaned)
    if len(digits) < 7 or len(digits) > 15:
        raise AppError("Please enter a valid phone number (7–15 digits).", 400)
    return cleaned


def safe_str(value: Any, max_len: int = 500) -> str:
    return str(value or "").strip()[:max_len]


def to_decimal(value: Any) -> Any:
    """Recursively convert floats to Decimal for DynamoDB compatibility."""
    if isinstance(value, bool):
        return value
    if isinstance(value, float):
        return Decimal(str(round(value, 2)))
    if isinstance(value, list):
        return [to_decimal(v) for v in value]
    if isinstance(value, dict):
        return {k: to_decimal(v) for k, v in value.items()}
    return value


def from_decimal(value: Any) -> Any:
    """Recursively convert Decimal values from DynamoDB to native int/float."""
    if isinstance(value, Decimal):
        return int(value) if value % 1 == 0 else float(value)
    if isinstance(value, list):
        return [from_decimal(v) for v in value]
    if isinstance(value, dict):
        return {k: from_decimal(v) for k, v in value.items()}
    return value


def sanitize_user(user: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    if not user:
        return None
    return {k: v for k, v in user.items() if k != "password_hash"}


def generate_confirmation_code() -> str:
    alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
    token = "".join(secrets.choice(alphabet) for _ in range(6))
    return f"BA-{date.today().strftime('%y%m')}-{token}"


def calculate_price_breakdown(price_per_night: float, nights: int) -> Dict[str, Any]:
    base_amount = round(float(price_per_night) * int(nights), 2)
    taxes = round(base_amount * HOTEL_TAX_RATE, 2)
    total_amount = round(base_amount + taxes, 2)
    return {
        "price_per_night": round(float(price_per_night), 2),
        "nights": int(nights),
        "base_amount": base_amount,
        "tax_rate": HOTEL_TAX_RATE,
        "taxes": taxes,
        "total_amount": total_amount,
        "currency": HOTEL_CURRENCY,
        "currency_symbol": CURRENCY_SYMBOL,
    }


def dates_overlap(start_a: str, end_a: str, start_b: str, end_b: str) -> bool:
    """Returns True if [start_a, end_a) overlaps [start_b, end_b)."""
    return start_a < end_b and end_a > start_b


# -----------------------------------------------------------------------------
# Seed Data Builder (Realistic Blissful Abodes Hotel Domain)
# -----------------------------------------------------------------------------

def build_seed_data() -> Dict[str, List[Dict[str, Any]]]:
    today = date.today()
    now_iso = utc_now_iso()

    def d(offset: int) -> str:
        return (today + timedelta(days=offset)).isoformat()

    users = [
        {
            "user_id": "usr-admin-01",
            "email": "admin@blissfulabodes.com",
            "full_name": "Ananya Sharma",
            "phone": "+91 98400 11220",
            "password_hash": generate_password_hash("Admin@123"),
            "role": "admin",
            "status": "active",
            "notifications_enabled": True,
            "created_at": d(-120) + "T09:00:00+00:00",
            "updated_at": now_iso,
            "last_login": now_iso,
        },
        {
            "user_id": "usr-staff-01",
            "email": "staff@blissfulabodes.com",
            "full_name": "Vikram Nair",
            "phone": "+91 98400 33441",
            "password_hash": generate_password_hash("Staff@123"),
            "role": "staff",
            "status": "active",
            "notifications_enabled": True,
            "created_at": d(-90) + "T09:30:00+00:00",
            "updated_at": now_iso,
            "last_login": now_iso,
        },
        {
            "user_id": "usr-staff-02",
            "email": "desk@blissfulabodes.com",
            "full_name": "Meera Krishnan",
            "phone": "+91 98400 55662",
            "password_hash": generate_password_hash("Staff@123"),
            "role": "staff",
            "status": "active",
            "notifications_enabled": True,
            "created_at": d(-60) + "T10:00:00+00:00",
            "updated_at": now_iso,
            "last_login": d(-1) + "T14:20:00+00:00",
        },
        {
            "user_id": "usr-guest-01",
            "email": "guest@blissfulabodes.com",
            "full_name": "Aarav Patel",
            "phone": "+91 98201 77883",
            "password_hash": generate_password_hash("Guest@123"),
            "role": "guest",
            "status": "active",
            "notifications_enabled": True,
            "created_at": d(-45) + "T11:15:00+00:00",
            "updated_at": now_iso,
            "last_login": now_iso,
        },
        {
            "user_id": "usr-guest-02",
            "email": "priya@blissfulabodes.com",
            "full_name": "Priya Menon",
            "phone": "+91 98845 99004",
            "password_hash": generate_password_hash("Guest@123"),
            "role": "guest",
            "status": "active",
            "notifications_enabled": True,
            "created_at": d(-30) + "T16:40:00+00:00",
            "updated_at": now_iso,
            "last_login": d(-2) + "T18:05:00+00:00",
        },
    ]

    rooms = [
        {
            "room_id": "room-101",
            "room_number": "101",
            "name": "Garden Courtyard Queen",
            "room_type": "Standard",
            "floor": 1,
            "price_per_night": 4800,
            "max_guests": 2,
            "bed_type": "Queen Bed",
            "size_sqft": 310,
            "description": "Sunlit sanctuary overlooking our frangipani courtyard, finished in warm oak, ivory linens, and travertine accents for restful solo or couple stays.",
            "amenities": ["High-Speed Wi-Fi", "Rain Shower", "Garden View", "Smart TV", "Work Desk", "In-Room Safe"],
            "image_url": "/static/images/room-standard.jpg",
            "operational_status": "available",
            "rating": 4.7,
            "featured": False,
            "created_at": d(-120) + "T08:00:00+00:00",
            "updated_at": now_iso,
        },
        {
            "room_id": "room-102",
            "room_number": "102",
            "name": "Serenity Classic Queen",
            "room_type": "Standard",
            "floor": 1,
            "price_per_night": 5200,
            "max_guests": 2,
            "bed_type": "Queen Bed",
            "size_sqft": 330,
            "description": "Calm minimalist retreat designed with acoustic serenity, brass reading sconces, organic cotton bedding, and curated morning tea service.",
            "amenities": ["High-Speed Wi-Fi", "Rain Shower", "Espresso Machine", "Smart TV", "Breakfast Included", "In-Room Safe"],
            "image_url": "/static/images/room-standard.jpg",
            "operational_status": "occupied",
            "rating": 4.8,
            "featured": False,
            "created_at": d(-120) + "T08:00:00+00:00",
            "updated_at": now_iso,
        },
        {
            "room_id": "room-103",
            "room_number": "103",
            "name": "Palm Terrace Twin",
            "room_type": "Standard",
            "floor": 1,
            "price_per_night": 5500,
            "max_guests": 2,
            "bed_type": "Twin Beds",
            "size_sqft": 345,
            "description": "Bright twin-bedded escape with sliding glass doors framing palm greenery, ideal for traveling companions and business retreats.",
            "amenities": ["High-Speed Wi-Fi", "Twin Beds", "Rain Shower", "Garden View", "Work Desk", "Breakfast Included"],
            "image_url": "/static/images/room-standard.jpg",
            "operational_status": "housekeeping",
            "rating": 4.6,
            "featured": False,
            "created_at": d(-120) + "T08:00:00+00:00",
            "updated_at": now_iso,
        },
        {
            "room_id": "room-201",
            "room_number": "201",
            "name": "Lotus Deluxe King",
            "room_type": "Deluxe",
            "floor": 2,
            "price_per_night": 7800,
            "max_guests": 2,
            "bed_type": "King Bed",
            "size_sqft": 430,
            "description": "Signature boutique room with floor-to-ceiling garden windows, plush champagne-accented king bedding, emerald lounge chair, and oak parquet floors.",
            "amenities": ["High-Speed Wi-Fi", "King Bed", "Private Balcony", "Garden View", "Mini Bar", "Espresso Machine", "Breakfast Included"],
            "image_url": "/static/images/room-deluxe.jpg",
            "operational_status": "available",
            "rating": 4.9,
            "featured": True,
            "created_at": d(-120) + "T08:00:00+00:00",
            "updated_at": now_iso,
        },
        {
            "room_id": "room-202",
            "room_number": "202",
            "name": "Emerald Canopy King",
            "room_type": "Deluxe",
            "floor": 2,
            "price_per_night": 8400,
            "max_guests": 3,
            "bed_type": "King Bed + Daybed",
            "size_sqft": 465,
            "description": "Elevated treetop retreat blending deep botanical tones, bespoke brass lighting, a deep soaking tub, and complimentary artisan breakfast.",
            "amenities": ["High-Speed Wi-Fi", "King Bed", "Soaking Tub", "Private Balcony", "Mini Bar", "Smart TV", "Breakfast Included"],
            "image_url": "/static/images/room-deluxe.jpg",
            "operational_status": "occupied",
            "rating": 4.8,
            "featured": False,
            "created_at": d(-120) + "T08:00:00+00:00",
            "updated_at": now_iso,
        },
        {
            "room_id": "room-203",
            "room_number": "203",
            "name": "Veranda Breeze Deluxe",
            "room_type": "Deluxe",
            "floor": 2,
            "price_per_night": 8900,
            "max_guests": 3,
            "bed_type": "King Bed",
            "size_sqft": 480,
            "description": "Expansive corner deluxe chamber featuring an airy wraparound veranda, handcrafted bath amenities, and seamless indoor-outdoor ambiance.",
            "amenities": ["High-Speed Wi-Fi", "King Bed", "Private Balcony", "Rain Shower", "Espresso Machine", "Work Desk", "In-Room Safe"],
            "image_url": "/static/images/room-deluxe.jpg",
            "operational_status": "maintenance",
            "rating": 4.7,
            "featured": False,
            "created_at": d(-120) + "T08:00:00+00:00",
            "updated_at": now_iso,
        },
        {
            "room_id": "room-301",
            "room_number": "301",
            "name": "Heritage Executive Suite",
            "room_type": "Executive Suite",
            "floor": 3,
            "price_per_night": 13500,
            "max_guests": 3,
            "bed_type": "King Bed",
            "size_sqft": 690,
            "description": "Architectural corner suite featuring a separate living salon with emerald velvet seating, honed marble coffee table, and golden-hour panoramic windows.",
            "amenities": ["High-Speed Wi-Fi", "King Bed", "Soaking Tub", "City Skyline View", "Mini Bar", "Espresso Machine", "Work Desk", "Breakfast Included"],
            "image_url": "/static/images/room-executive.jpg",
            "operational_status": "available",
            "rating": 4.9,
            "featured": True,
            "created_at": d(-120) + "T08:00:00+00:00",
            "updated_at": now_iso,
        },
        {
            "room_id": "room-302",
            "room_number": "302",
            "name": "Sanctuary Grand Suite",
            "room_type": "Executive Suite",
            "floor": 3,
            "price_per_night": 14900,
            "max_guests": 4,
            "bed_type": "King Bed + Sofa Suite",
            "size_sqft": 740,
            "description": "Refined executive residence with walnut paneling, curated dining nook, rainfall spa bath, and complimentary airport chauffeur transfer.",
            "amenities": ["High-Speed Wi-Fi", "King Bed", "Soaking Tub", "Private Balcony", "Butler Service", "Airport Transfer", "Breakfast Included"],
            "image_url": "/static/images/room-executive.jpg",
            "operational_status": "available",
            "rating": 4.9,
            "featured": False,
            "created_at": d(-120) + "T08:00:00+00:00",
            "updated_at": now_iso,
        },
        {
            "room_id": "room-401",
            "room_number": "401",
            "name": "Royal Garden Family Villa",
            "room_type": "Family Villa",
            "floor": 4,
            "price_per_night": 18500,
            "max_guests": 5,
            "bed_type": "Two Queen Beds",
            "size_sqft": 980,
            "description": "Private sanctuary tailored for families, complete with arched wooden doors leading to a sunlit garden patio, twin plush beds, and warm terracotta living space.",
            "amenities": ["High-Speed Wi-Fi", "Twin Beds", "Family Lounge", "Private Pool", "Garden View", "Breakfast Included", "Airport Transfer"],
            "image_url": "/static/images/room-villa.jpg",
            "operational_status": "available",
            "rating": 5.0,
            "featured": True,
            "created_at": d(-120) + "T08:00:00+00:00",
            "updated_at": now_iso,
        },
        {
            "room_id": "room-402",
            "room_number": "402",
            "name": "Blissful Presidential Penthouse",
            "room_type": "Presidential Suite",
            "floor": 4,
            "price_per_night": 29000,
            "max_guests": 4,
            "bed_type": "Emperor King Bed",
            "size_sqft": 1450,
            "description": "Our crown jewel penthouse featuring 270-degree sunset glass walls, sculptural terrace soaking lounge, dedicated butler, and bespoke fine-dining service.",
            "amenities": ["High-Speed Wi-Fi", "King Bed", "Soaking Tub", "Private Pool", "City Skyline View", "Butler Service", "Airport Transfer", "Mini Bar", "Breakfast Included"],
            "image_url": "/static/images/room-presidential.jpg",
            "operational_status": "available",
            "rating": 5.0,
            "featured": True,
            "created_at": d(-120) + "T08:00:00+00:00",
            "updated_at": now_iso,
        },
    ]

    def make_booking(
        bid: str,
        code: str,
        user_id: str,
        guest_name: str,
        guest_email: str,
        guest_phone: str,
        room: Dict[str, Any],
        check_in: str,
        check_out: str,
        guests_count: int,
        status: str,
        payment_status: str,
        special_requests: str = "",
        source: str = "online",
        created_offset: int = -3,
    ) -> Dict[str, Any]:
        nights = (parse_iso_date(check_out) - parse_iso_date(check_in)).days
        pricing = calculate_price_breakdown(room["price_per_night"], nights)
        return {
            "booking_id": bid,
            "confirmation_code": code,
            "user_id": user_id,
            "room_id": room["room_id"],
            "room_number": room["room_number"],
            "room_name": room["name"],
            "room_type": room["room_type"],
            "guest_name": guest_name,
            "guest_email": guest_email,
            "guest_phone": guest_phone,
            "check_in": check_in,
            "check_out": check_out,
            "nights": nights,
            "guests_count": guests_count,
            "price_per_night": pricing["price_per_night"],
            "base_amount": pricing["base_amount"],
            "taxes": pricing["taxes"],
            "total_amount": pricing["total_amount"],
            "special_requests": special_requests,
            "status": status,
            "payment_status": payment_status,
            "booking_source": source,
            "created_by": user_id,
            "created_at": d(created_offset) + "T10:30:00+00:00",
            "updated_at": now_iso,
        }

    room_map = {r["room_id"]: r for r in rooms}
    bookings = [
        # Currently checked in (matches occupied rooms 102 & 202)
        make_booking(
            "bkg-1001", "BA-DEMO-102A", "usr-guest-01", "Aarav Patel",
            "guest@blissfulabodes.com", "+91 98201 77883", room_map["room-102"],
            d(-1), d(2), 2, "checked_in", "paid",
            "Early breakfast tray preferred at 7:30 AM.", "online", -4,
        ),
        make_booking(
            "bkg-1002", "BA-DEMO-202B", "usr-guest-02", "Priya Menon",
            "priya@blissfulabodes.com", "+91 98845 99004", room_map["room-202"],
            d(-2), d(0), 2, "checked_in", "paid",
            "Late checkout requested if available.", "online", -7,
        ),
        # Arriving today (confirmed)
        make_booking(
            "bkg-1003", "BA-DEMO-201C", "usr-guest-01", "Aarav Patel",
            "guest@blissfulabodes.com", "+91 98201 77883", room_map["room-201"],
            d(0), d(3), 2, "confirmed", "paid",
            "Anniversary floral arrangement on arrival.", "online", -5,
        ),
        make_booking(
            "bkg-1004", "BA-DEMO-301D", "usr-guest-02", "Priya Menon",
            "priya@blissfulabodes.com", "+91 98845 99004", room_map["room-301"],
            d(0), d(2), 2, "confirmed", "paid",
            "Quiet high-floor preference confirmed.", "walk_in", -1,
        ),
        # Upcoming future reservations
        make_booking(
            "bkg-1005", "BA-DEMO-401E", "usr-guest-01", "Aarav Patel",
            "guest@blissfulabodes.com", "+91 98201 77883", room_map["room-401"],
            d(4), d(7), 4, "confirmed", "paid",
            "Traveling with two children; extra towels appreciated.", "online", -2,
        ),
        make_booking(
            "bkg-1006", "BA-DEMO-402F", "usr-guest-02", "Priya Menon",
            "priya@blissfulabodes.com", "+91 98845 99004", room_map["room-402"],
            d(8), d(10), 2, "confirmed", "pending",
            "Airport pickup from Terminal 2 at 18:00.", "online", -1,
        ),
        # Past completed check-outs (gives realistic revenue analytics)
        make_booking(
            "bkg-1007", "BA-DEMO-302G", "usr-guest-01", "Aarav Patel",
            "guest@blissfulabodes.com", "+91 98201 77883", room_map["room-302"],
            d(-9), d(-6), 2, "checked_out", "paid",
            "Business conference stay.", "online", -15,
        ),
        make_booking(
            "bkg-1008", "BA-DEMO-101H", "usr-guest-02", "Priya Menon",
            "priya@blissfulabodes.com", "+91 98845 99004", room_map["room-101"],
            d(-6), d(-4), 1, "checked_out", "paid",
            "", "online", -10,
        ),
        # Cancelled reservation
        make_booking(
            "bkg-1009", "BA-DEMO-103J", "usr-guest-02", "Priya Menon",
            "priya@blissfulabodes.com", "+91 98845 99004", room_map["room-103"],
            d(5), d(7), 2, "cancelled", "refunded",
            "Rescheduled travel plans.", "online", -8,
        ),
    ]

    notifications = [
        {
            "notification_id": "ntf-seed-01",
            "event_type": "BOOKING_CONFIRMED",
            "recipient_email": "guest@blissfulabodes.com",
            "subject": "Booking Confirmed — BA-DEMO-201C (Lotus Deluxe King)",
            "message": "Dear Aarav Patel, your stay in Room 201 (Lotus Deluxe King) from "
                       f"{d(0)} to {d(3)} is confirmed. Total: {CURRENCY_SYMBOL}{bookings[2]['total_amount']:,.2f}.",
            "delivery_mode": "local_simulation",
            "status": "simulated",
            "sns_message_id": "sim-sns-201c-seed",
            "related_id": "bkg-1003",
            "user_id": "usr-guest-01",
            "created_at": d(-5) + "T10:31:00+00:00",
        },
        {
            "notification_id": "ntf-seed-02",
            "event_type": "CHECK_IN",
            "recipient_email": "guest@blissfulabodes.com",
            "subject": "Welcome to Blissful Abodes — Room 102 Checked In",
            "message": "Welcome Aarav Patel! You are checked into Room 102 (Serenity Classic Queen). Enjoy your stay.",
            "delivery_mode": "local_simulation",
            "status": "simulated",
            "sns_message_id": "sim-sns-102a-seed",
            "related_id": "bkg-1001",
            "user_id": "usr-guest-01",
            "created_at": d(-1) + "T14:05:00+00:00",
        },
        {
            "notification_id": "ntf-seed-03",
            "event_type": "ROOM_STATUS_CHANGED",
            "recipient_email": "staff@blissfulabodes.com",
            "subject": "Room 203 Marked Under Maintenance",
            "message": "Room 203 (Veranda Breeze Deluxe) operational status updated to maintenance for AC servicing.",
            "delivery_mode": "local_simulation",
            "status": "simulated",
            "sns_message_id": "sim-sns-203m-seed",
            "related_id": "room-203",
            "user_id": "usr-staff-01",
            "created_at": d(-1) + "T16:10:00+00:00",
        },
        {
            "notification_id": "ntf-seed-04",
            "event_type": "BOOKING_CANCELLED",
            "recipient_email": "priya@blissfulabodes.com",
            "subject": "Booking Cancelled — BA-DEMO-103J",
            "message": "Your reservation BA-DEMO-103J for Room 103 has been cancelled and refund initiated.",
            "delivery_mode": "local_simulation",
            "status": "simulated",
            "sns_message_id": "sim-sns-103j-seed",
            "related_id": "bkg-1009",
            "user_id": "usr-guest-02",
            "created_at": d(-6) + "T11:20:00+00:00",
        },
    ]

    audit_logs = [
        {
            "log_id": "aud-seed-01",
            "timestamp": d(-1) + "T14:05:00+00:00",
            "actor_id": "usr-staff-01",
            "actor_name": "Vikram Nair",
            "actor_role": "staff",
            "action": "GUEST_CHECK_IN",
            "target_type": "booking",
            "target_id": "bkg-1001",
            "details": "Checked in Aarav Patel to Room 102 (BA-DEMO-102A).",
            "ip_address": "127.0.0.1",
        },
        {
            "log_id": "aud-seed-02",
            "timestamp": d(-1) + "T16:10:00+00:00",
            "actor_id": "usr-staff-01",
            "actor_name": "Vikram Nair",
            "actor_role": "staff",
            "action": "ROOM_STATUS_UPDATED",
            "target_type": "room",
            "target_id": "room-203",
            "details": "Room 203 changed from available to maintenance.",
            "ip_address": "127.0.0.1",
        },
        {
            "log_id": "aud-seed-03",
            "timestamp": d(-2) + "T09:00:00+00:00",
            "actor_id": "usr-admin-01",
            "actor_name": "Ananya Sharma",
            "actor_role": "admin",
            "action": "SYSTEM_INITIALIZED",
            "target_type": "system",
            "target_id": "blissful-abodes",
            "details": "Seeded Blissful Abodes hotel catalog, RBAC roles, and reservation records.",
            "ip_address": "127.0.0.1",
        },
    ]

    return {
        "users": users,
        "rooms": rooms,
        "bookings": bookings,
        "notifications": notifications,
        "audit_logs": audit_logs,
    }


# -----------------------------------------------------------------------------
# Storage Backends: Local JSON Demo Store & Amazon DynamoDB Store
# -----------------------------------------------------------------------------

class LocalJSONStore:
    """Thread-safe persistent JSON datastore for local development & demo mode."""

    mode = "local"

    def __init__(self, path: Path):
        self.path = path
        self.lock = threading.RLock()
        self._ensure_initialized()

    def _ensure_initialized(self) -> None:
        with self.lock:
            if not self.path.exists() or self.path.stat().st_size == 0:
                self._write_unsafe(build_seed_data())
                logger.info("Initialized local demo datastore at %s", self.path)
            else:
                try:
                    data = self._read_unsafe()
                    changed = False
                    defaults = build_seed_data()
                    for key in ("users", "rooms", "bookings", "notifications", "audit_logs"):
                        if key not in data or not isinstance(data[key], list):
                            data[key] = defaults[key]
                            changed = True
                    if changed:
                        self._write_unsafe(data)
                except (json.JSONDecodeError, OSError):
                    logger.warning("Corrupted demo_data.json detected; re-seeding.")
                    self._write_unsafe(build_seed_data())

    def _read_unsafe(self) -> Dict[str, List[Dict[str, Any]]]:
        with self.path.open("r", encoding="utf-8") as fh:
            return json.load(fh)

    def _write_unsafe(self, data: Dict[str, List[Dict[str, Any]]]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp_path = self.path.with_suffix(".json.tmp")
        with tmp_path.open("w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2, ensure_ascii=False)
        os.replace(tmp_path, self.path)

    # Users
    def list_users(self) -> List[Dict[str, Any]]:
        with self.lock:
            return sorted(self._read_unsafe()["users"], key=lambda u: u.get("created_at", ""), reverse=True)

    def get_user_by_id(self, user_id: str) -> Optional[Dict[str, Any]]:
        with self.lock:
            for u in self._read_unsafe()["users"]:
                if u["user_id"] == user_id:
                    return dict(u)
        return None

    def get_user_by_email(self, email: str) -> Optional[Dict[str, Any]]:
        target = email.strip().lower()
        with self.lock:
            for u in self._read_unsafe()["users"]:
                if u["email"].strip().lower() == target:
                    return dict(u)
        return None

    def create_user(self, user: Dict[str, Any]) -> Dict[str, Any]:
        with self.lock:
            data = self._read_unsafe()
            data["users"].append(dict(user))
            self._write_unsafe(data)
            return dict(user)

    def update_user(self, user_id: str, updates: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        with self.lock:
            data = self._read_unsafe()
            for u in data["users"]:
                if u["user_id"] == user_id:
                    u.update(updates)
                    u["updated_at"] = utc_now_iso()
                    self._write_unsafe(data)
                    return dict(u)
        return None

    def delete_user(self, user_id: str) -> bool:
        with self.lock:
            data = self._read_unsafe()
            before = len(data["users"])
            data["users"] = [u for u in data["users"] if u["user_id"] != user_id]
            if len(data["users"]) < before:
                self._write_unsafe(data)
                return True
        return False

    # Rooms
    def list_rooms(self) -> List[Dict[str, Any]]:
        with self.lock:
            return sorted(self._read_unsafe()["rooms"], key=lambda r: (int(r.get("floor", 0)), str(r.get("room_number", ""))))

    def get_room(self, room_id: str) -> Optional[Dict[str, Any]]:
        with self.lock:
            for r in self._read_unsafe()["rooms"]:
                if r["room_id"] == room_id:
                    return dict(r)
        return None

    def create_room(self, room: Dict[str, Any]) -> Dict[str, Any]:
        with self.lock:
            data = self._read_unsafe()
            data["rooms"].append(dict(room))
            self._write_unsafe(data)
            return dict(room)

    def update_room(self, room_id: str, updates: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        with self.lock:
            data = self._read_unsafe()
            for r in data["rooms"]:
                if r["room_id"] == room_id:
                    r.update(updates)
                    r["updated_at"] = utc_now_iso()
                    self._write_unsafe(data)
                    return dict(r)
        return None

    def delete_room(self, room_id: str) -> bool:
        with self.lock:
            data = self._read_unsafe()
            before = len(data["rooms"])
            data["rooms"] = [r for r in data["rooms"] if r["room_id"] != room_id]
            if len(data["rooms"]) < before:
                self._write_unsafe(data)
                return True
        return False

    # Bookings
    def list_bookings(self) -> List[Dict[str, Any]]:
        with self.lock:
            return sorted(self._read_unsafe()["bookings"], key=lambda b: b.get("created_at", ""), reverse=True)

    def get_booking(self, booking_id: str) -> Optional[Dict[str, Any]]:
        with self.lock:
            for b in self._read_unsafe()["bookings"]:
                if b["booking_id"] == booking_id:
                    return dict(b)
        return None

    def get_bookings_for_user(self, user_id: str) -> List[Dict[str, Any]]:
        with self.lock:
            items = [b for b in self._read_unsafe()["bookings"] if b.get("user_id") == user_id]
            return sorted(items, key=lambda b: b.get("created_at", ""), reverse=True)

    def get_bookings_for_room(self, room_id: str) -> List[Dict[str, Any]]:
        with self.lock:
            return [b for b in self._read_unsafe()["bookings"] if b.get("room_id") == room_id]

    def create_booking(self, booking: Dict[str, Any]) -> Dict[str, Any]:
        with self.lock:
            data = self._read_unsafe()
            # Atomic overlap check inside the lock prevents double booking
            for existing in data["bookings"]:
                if (
                    existing.get("room_id") == booking["room_id"]
                    and existing.get("status") in ACTIVE_BOOKING_STATUSES
                    and dates_overlap(
                        existing["check_in"], existing["check_out"],
                        booking["check_in"], booking["check_out"],
                    )
                ):
                    raise AppError(
                        f"Room {booking['room_number']} is already booked from "
                        f"{existing['check_in']} to {existing['check_out']}. Please choose different dates.",
                        409,
                    )
            data["bookings"].append(dict(booking))
            self._write_unsafe(data)
            return dict(booking)

    def update_booking(self, booking_id: str, updates: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        with self.lock:
            data = self._read_unsafe()
            for b in data["bookings"]:
                if b["booking_id"] == booking_id:
                    b.update(updates)
                    b["updated_at"] = utc_now_iso()
                    self._write_unsafe(data)
                    return dict(b)
        return None

    def delete_booking(self, booking_id: str) -> bool:
        with self.lock:
            data = self._read_unsafe()
            before = len(data["bookings"])
            data["bookings"] = [b for b in data["bookings"] if b["booking_id"] != booking_id]
            if len(data["bookings"]) < before:
                self._write_unsafe(data)
                return True
        return False

    # Notifications
    def list_notifications(self, limit: int = 100, user_id: Optional[str] = None) -> List[Dict[str, Any]]:
        with self.lock:
            items = self._read_unsafe()["notifications"]
            if user_id:
                items = [n for n in items if n.get("user_id") == user_id]
            return sorted(items, key=lambda n: n.get("created_at", ""), reverse=True)[:limit]

    def create_notification(self, notif: Dict[str, Any]) -> Dict[str, Any]:
        with self.lock:
            data = self._read_unsafe()
            data["notifications"].append(dict(notif))
            if len(data["notifications"]) > 500:
                data["notifications"] = sorted(
                    data["notifications"], key=lambda n: n.get("created_at", ""), reverse=True
                )[:500]
            self._write_unsafe(data)
            return dict(notif)

    # Audit Logs
    def list_audit_logs(self, limit: int = 100) -> List[Dict[str, Any]]:
        with self.lock:
            items = self._read_unsafe()["audit_logs"]
            return sorted(items, key=lambda a: a.get("timestamp", ""), reverse=True)[:limit]

    def create_audit_log(self, entry: Dict[str, Any]) -> Dict[str, Any]:
        with self.lock:
            data = self._read_unsafe()
            data["audit_logs"].append(dict(entry))
            if len(data["audit_logs"]) > 500:
                data["audit_logs"] = sorted(
                    data["audit_logs"], key=lambda a: a.get("timestamp", ""), reverse=True
                )[:500]
            self._write_unsafe(data)
            return dict(entry)

    def health_info(self) -> Dict[str, Any]:
        with self.lock:
            data = self._read_unsafe()
            return {
                "backend": "local_json",
                "status": "healthy",
                "path": str(self.path.relative_to(BASE_DIR)),
                "counts": {k: len(v) for k, v in data.items()},
            }


class DynamoDBStore:
    """Amazon DynamoDB backend using Boto3's default credential chain (IAM Role / Instance Profile)."""

    mode = "aws"

    def __init__(self, region: str, table_names: Dict[str, str]):
        self.region = region
        self.table_names = table_names
        boto_cfg = BotoConfig(
            region_name=region,
            connect_timeout=4,
            read_timeout=6,
            retries={"max_attempts": 2, "mode": "standard"},
        )
        self.dynamodb = boto3.resource("dynamodb", region_name=region, config=boto_cfg)
        self.users_table = self.dynamodb.Table(table_names["users"])
        self.rooms_table = self.dynamodb.Table(table_names["rooms"])
        self.bookings_table = self.dynamodb.Table(table_names["bookings"])
        self.notifications_table = self.dynamodb.Table(table_names["notifications"])
        self.audit_logs_table = self.dynamodb.Table(table_names["audit_logs"])
        self._booking_lock = threading.RLock()

    def _handle_aws_error(self, exc: Exception, operation: str) -> DataStoreError:
        logger.error("DynamoDB error during %s: %s", operation, exc)
        if isinstance(exc, (NoCredentialsError, PartialCredentialsError)):
            return DataStoreError(
                "AWS credentials are not available. Attach an IAM Instance Profile to EC2 "
                "or switch APP_MODE=local for demo mode.",
                503,
            )
        if isinstance(exc, ClientError):
            code = exc.response.get("Error", {}).get("Code", "ClientError")
            if code == "AccessDeniedException":
                return DataStoreError(
                    f"IAM permission denied for DynamoDB operation ({operation}). "
                    "Verify the attached EC2 IAM policy.",
                    403,
                )
            if code == "ResourceNotFoundException":
                return DataStoreError(
                    f"Required DynamoDB table not found during {operation}. "
                    "Create the configured tables in AWS DynamoDB first.",
                    503,
                )
            return DataStoreError(f"DynamoDB service error ({code}) during {operation}.", 503)
        return DataStoreError(f"Unexpected AWS error during {operation}.", 503)

    def _scan_all(self, table: Any, operation: str) -> List[Dict[str, Any]]:
        try:
            items: List[Dict[str, Any]] = []
            resp = table.scan()
            items.extend(resp.get("Items", []))
            while "LastEvaluatedKey" in resp:
                resp = table.scan(ExclusiveStartKey=resp["LastEvaluatedKey"])
                items.extend(resp.get("Items", []))
            return [from_decimal(i) for i in items]
        except (ClientError, NoCredentialsError, PartialCredentialsError, BotoCoreError) as exc:
            raise self._handle_aws_error(exc, operation) from exc

    def _update_item(self, table: Any, key_dict: Dict[str, Any], updates: Dict[str, Any], operation: str) -> Optional[Dict[str, Any]]:
        clean = {k: v for k, v in updates.items() if k not in key_dict}
        if not clean:
            resp = table.get_item(Key=key_dict)
            return from_decimal(resp.get("Item"))
        expr_parts = []
        expr_names: Dict[str, str] = {}
        expr_values: Dict[str, Any] = {}
        for idx, (col, val) in enumerate(clean.items()):
            nk = f"#k{idx}"
            vk = f":v{idx}"
            expr_parts.append(f"{nk} = {vk}")
            expr_names[nk] = col
            expr_values[vk] = to_decimal(val)
        try:
            resp = table.update_item(
                Key=key_dict,
                UpdateExpression="SET " + ", ".join(expr_parts),
                ExpressionAttributeNames=expr_names,
                ExpressionAttributeValues=expr_values,
                ConditionExpression=f"attribute_exists({list(key_dict.keys())[0]})",
                ReturnValues="ALL_NEW",
            )
            return from_decimal(resp.get("Attributes"))
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") == "ConditionalCheckFailedException":
                return None
            raise self._handle_aws_error(exc, operation) from exc
        except (NoCredentialsError, PartialCredentialsError, BotoCoreError) as exc:
            raise self._handle_aws_error(exc, operation) from exc

    # Users
    def list_users(self) -> List[Dict[str, Any]]:
        return sorted(self._scan_all(self.users_table, "list_users"), key=lambda u: u.get("created_at", ""), reverse=True)

    def get_user_by_id(self, user_id: str) -> Optional[Dict[str, Any]]:
        try:
            resp = self.users_table.get_item(Key={"user_id": user_id})
            return from_decimal(resp.get("Item"))
        except (ClientError, NoCredentialsError, PartialCredentialsError, BotoCoreError) as exc:
            raise self._handle_aws_error(exc, "get_user_by_id") from exc

    def get_user_by_email(self, email: str) -> Optional[Dict[str, Any]]:
        target = email.strip().lower()
        try:
            resp = self.users_table.query(
                IndexName="email-index",
                KeyConditionExpression=Key("email").eq(target),
                Limit=1,
            )
            items = resp.get("Items", [])
            return from_decimal(items[0]) if items else None
        except ClientError as exc:
            # Fallback to scan if email-index GSI has not been provisioned
            if exc.response.get("Error", {}).get("Code") in {"ValidationException", "ResourceNotFoundException"}:
                for u in self._scan_all(self.users_table, "get_user_by_email_scan"):
                    if str(u.get("email", "")).strip().lower() == target:
                        return u
                return None
            raise self._handle_aws_error(exc, "get_user_by_email") from exc
        except (NoCredentialsError, PartialCredentialsError, BotoCoreError) as exc:
            raise self._handle_aws_error(exc, "get_user_by_email") from exc

    def create_user(self, user: Dict[str, Any]) -> Dict[str, Any]:
        try:
            self.users_table.put_item(
                Item=to_decimal(user),
                ConditionExpression="attribute_not_exists(user_id)",
            )
            return dict(user)
        except (ClientError, NoCredentialsError, PartialCredentialsError, BotoCoreError) as exc:
            raise self._handle_aws_error(exc, "create_user") from exc

    def update_user(self, user_id: str, updates: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        payload = dict(updates)
        payload["updated_at"] = utc_now_iso()
        return self._update_item(self.users_table, {"user_id": user_id}, payload, "update_user")

    def delete_user(self, user_id: str) -> bool:
        try:
            self.users_table.delete_item(Key={"user_id": user_id})
            return True
        except (ClientError, NoCredentialsError, PartialCredentialsError, BotoCoreError) as exc:
            raise self._handle_aws_error(exc, "delete_user") from exc

    # Rooms
    def list_rooms(self) -> List[Dict[str, Any]]:
        return sorted(
            self._scan_all(self.rooms_table, "list_rooms"),
            key=lambda r: (int(r.get("floor", 0)), str(r.get("room_number", ""))),
        )

    def get_room(self, room_id: str) -> Optional[Dict[str, Any]]:
        try:
            resp = self.rooms_table.get_item(Key={"room_id": room_id})
            return from_decimal(resp.get("Item"))
        except (ClientError, NoCredentialsError, PartialCredentialsError, BotoCoreError) as exc:
            raise self._handle_aws_error(exc, "get_room") from exc

    def create_room(self, room: Dict[str, Any]) -> Dict[str, Any]:
        try:
            self.rooms_table.put_item(
                Item=to_decimal(room),
                ConditionExpression="attribute_not_exists(room_id)",
            )
            return dict(room)
        except (ClientError, NoCredentialsError, PartialCredentialsError, BotoCoreError) as exc:
            raise self._handle_aws_error(exc, "create_room") from exc

    def update_room(self, room_id: str, updates: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        payload = dict(updates)
        payload["updated_at"] = utc_now_iso()
        return self._update_item(self.rooms_table, {"room_id": room_id}, payload, "update_room")

    def delete_room(self, room_id: str) -> bool:
        try:
            self.rooms_table.delete_item(Key={"room_id": room_id})
            return True
        except (ClientError, NoCredentialsError, PartialCredentialsError, BotoCoreError) as exc:
            raise self._handle_aws_error(exc, "delete_room") from exc

    # Bookings
    def list_bookings(self) -> List[Dict[str, Any]]:
        return sorted(self._scan_all(self.bookings_table, "list_bookings"), key=lambda b: b.get("created_at", ""), reverse=True)

    def get_booking(self, booking_id: str) -> Optional[Dict[str, Any]]:
        try:
            resp = self.bookings_table.get_item(Key={"booking_id": booking_id})
            return from_decimal(resp.get("Item"))
        except (ClientError, NoCredentialsError, PartialCredentialsError, BotoCoreError) as exc:
            raise self._handle_aws_error(exc, "get_booking") from exc

    def get_bookings_for_user(self, user_id: str) -> List[Dict[str, Any]]:
        try:
            resp = self.bookings_table.query(
                IndexName="user_id-index",
                KeyConditionExpression=Key("user_id").eq(user_id),
            )
            items = [from_decimal(i) for i in resp.get("Items", [])]
            return sorted(items, key=lambda b: b.get("created_at", ""), reverse=True)
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") in {"ValidationException", "ResourceNotFoundException"}:
                items = [b for b in self._scan_all(self.bookings_table, "get_bookings_for_user_scan") if b.get("user_id") == user_id]
                return sorted(items, key=lambda b: b.get("created_at", ""), reverse=True)
            raise self._handle_aws_error(exc, "get_bookings_for_user") from exc
        except (NoCredentialsError, PartialCredentialsError, BotoCoreError) as exc:
            raise self._handle_aws_error(exc, "get_bookings_for_user") from exc

    def get_bookings_for_room(self, room_id: str) -> List[Dict[str, Any]]:
        try:
            resp = self.bookings_table.query(
                IndexName="room_id-index",
                KeyConditionExpression=Key("room_id").eq(room_id),
            )
            return [from_decimal(i) for i in resp.get("Items", [])]
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") in {"ValidationException", "ResourceNotFoundException"}:
                return [b for b in self._scan_all(self.bookings_table, "get_bookings_for_room_scan") if b.get("room_id") == room_id]
            raise self._handle_aws_error(exc, "get_bookings_for_room") from exc
        except (NoCredentialsError, PartialCredentialsError, BotoCoreError) as exc:
            raise self._handle_aws_error(exc, "get_bookings_for_room") from exc

    def create_booking(self, booking: Dict[str, Any]) -> Dict[str, Any]:
        with self._booking_lock:
            existing_list = self.get_bookings_for_room(booking["room_id"])
            for existing in existing_list:
                if (
                    existing.get("status") in ACTIVE_BOOKING_STATUSES
                    and dates_overlap(
                        existing["check_in"], existing["check_out"],
                        booking["check_in"], booking["check_out"],
                    )
                ):
                    raise AppError(
                        f"Room {booking['room_number']} is already booked from "
                        f"{existing['check_in']} to {existing['check_out']}. Please choose different dates.",
                        409,
                    )
            try:
                self.bookings_table.put_item(
                    Item=to_decimal(booking),
                    ConditionExpression="attribute_not_exists(booking_id)",
                )
                return dict(booking)
            except (ClientError, NoCredentialsError, PartialCredentialsError, BotoCoreError) as exc:
                raise self._handle_aws_error(exc, "create_booking") from exc

    def update_booking(self, booking_id: str, updates: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        payload = dict(updates)
        payload["updated_at"] = utc_now_iso()
        return self._update_item(self.bookings_table, {"booking_id": booking_id}, payload, "update_booking")

    def delete_booking(self, booking_id: str) -> bool:
        try:
            self.bookings_table.delete_item(Key={"booking_id": booking_id})
            return True
        except (ClientError, NoCredentialsError, PartialCredentialsError, BotoCoreError) as exc:
            raise self._handle_aws_error(exc, "delete_booking") from exc

    # Notifications
    def list_notifications(self, limit: int = 100, user_id: Optional[str] = None) -> List[Dict[str, Any]]:
        items = self._scan_all(self.notifications_table, "list_notifications")
        if user_id:
            items = [n for n in items if n.get("user_id") == user_id]
        return sorted(items, key=lambda n: n.get("created_at", ""), reverse=True)[:limit]

    def create_notification(self, notif: Dict[str, Any]) -> Dict[str, Any]:
        try:
            self.notifications_table.put_item(Item=to_decimal(notif))
            return dict(notif)
        except (ClientError, NoCredentialsError, PartialCredentialsError, BotoCoreError) as exc:
            raise self._handle_aws_error(exc, "create_notification") from exc

    # Audit Logs
    def list_audit_logs(self, limit: int = 100) -> List[Dict[str, Any]]:
        items = self._scan_all(self.audit_logs_table, "list_audit_logs")
        return sorted(items, key=lambda a: a.get("timestamp", ""), reverse=True)[:limit]

    def create_audit_log(self, entry: Dict[str, Any]) -> Dict[str, Any]:
        try:
            self.audit_logs_table.put_item(Item=to_decimal(entry))
            return dict(entry)
        except (ClientError, NoCredentialsError, PartialCredentialsError, BotoCoreError) as exc:
            raise self._handle_aws_error(exc, "create_audit_log") from exc

    def health_info(self) -> Dict[str, Any]:
        statuses: Dict[str, str] = {}
        overall = "healthy"
        for logical, tbl_name in self.table_names.items():
            try:
                tbl = getattr(self, f"{logical}_table")
                tbl.load()
                statuses[tbl_name] = "ACTIVE"
            except Exception as exc:
                overall = "degraded"
                statuses[tbl_name] = f"ERROR: {type(exc).__name__}"
        return {
            "backend": "aws_dynamodb",
            "region": self.region,
            "status": overall,
            "tables": statuses,
        }


# -----------------------------------------------------------------------------
# Amazon SNS Notification Service (with Local Simulation Mode)
# -----------------------------------------------------------------------------

class NotificationService:
    def __init__(self, store_obj: Any, mode: str, region: str, topic_arn: str):
        self.store = store_obj
        self.mode = mode
        self.region = region
        self.topic_arn = topic_arn
        self._sns_client = None
        if self.mode == "aws" and self.topic_arn:
            boto_cfg = BotoConfig(region_name=region, connect_timeout=4, read_timeout=6, retries={"max_attempts": 2})
            self._sns_client = boto3.client("sns", region_name=region, config=boto_cfg)

    def send(
        self,
        event_type: str,
        recipient_email: str,
        subject: str,
        message: str,
        related_id: str = "",
        user_id: str = "",
    ) -> Dict[str, Any]:
        notif_id = f"ntf-{uuid.uuid4().hex[:10]}"
        now_iso = utc_now_iso()
        delivery_mode = "local_simulation"
        status = "simulated"
        sns_message_id = f"sim-sns-{uuid.uuid4().hex[:12]}"

        if self.mode == "aws" and self._sns_client and self.topic_arn:
            delivery_mode = "aws_sns"
            try:
                response = self._sns_client.publish(
                    TopicArn=self.topic_arn,
                    Subject=subject[:100],
                    Message=json.dumps(
                        {
                            "hotel": "Blissful Abodes",
                            "event_type": event_type,
                            "recipient_email": recipient_email,
                            "subject": subject,
                            "message": message,
                            "related_id": related_id,
                            "timestamp": now_iso,
                        },
                        indent=2,
                    ),
                    MessageAttributes={
                        "event_type": {"DataType": "String", "StringValue": event_type},
                        "recipient_email": {"DataType": "String", "StringValue": recipient_email or "broadcast"},
                    },
                )
                sns_message_id = response.get("MessageId", "")
                status = "sent"
                logger.info("Published SNS notification [%s] MessageId=%s", event_type, sns_message_id)
            except (ClientError, NoCredentialsError, PartialCredentialsError, BotoCoreError) as exc:
                status = "failed"
                sns_message_id = ""
                logger.error("Failed to publish SNS notification [%s]: %s", event_type, exc)
        else:
            logger.info(
                "[LOCAL SNS SIMULATION] Event=%s | To=%s | Subject=%s | ID=%s",
                event_type, recipient_email, subject, sns_message_id,
            )

        record = {
            "notification_id": notif_id,
            "event_type": event_type,
            "recipient_email": recipient_email,
            "subject": subject,
            "message": message,
            "delivery_mode": delivery_mode,
            "status": status,
            "sns_message_id": sns_message_id,
            "related_id": related_id,
            "user_id": user_id,
            "created_at": now_iso,
        }
        try:
            self.store.create_notification(record)
        except Exception as exc:
            logger.error("Could not persist notification record: %s", exc)
        return record


# Initialize Datastore & Notification Service
if APP_MODE == "aws":
    store: Any = DynamoDBStore(AWS_REGION, TABLE_NAMES)
    logger.info("Running Blissful Abodes in AWS DynamoDB + SNS mode (region=%s).", AWS_REGION)
else:
    store = LocalJSONStore(LOCAL_DATA_FILE)
    logger.info("Running Blissful Abodes in LOCAL DEMO mode (%s).", LOCAL_DATA_FILE)

notifier = NotificationService(store, APP_MODE, AWS_REGION, SNS_TOPIC_ARN)


# -----------------------------------------------------------------------------
# Audit Logging, Availability Logic & Auth Decorators
# -----------------------------------------------------------------------------

def record_audit(actor: Optional[Dict[str, Any]], action: str, target_type: str, target_id: str, details: str) -> None:
    try:
        store.create_audit_log(
            {
                "log_id": f"aud-{uuid.uuid4().hex[:10]}",
                "timestamp": utc_now_iso(),
                "actor_id": actor["user_id"] if actor else "system",
                "actor_name": actor["full_name"] if actor else "System",
                "actor_role": actor["role"] if actor else "system",
                "action": action,
                "target_type": target_type,
                "target_id": target_id,
                "details": safe_str(details, 400),
                "ip_address": request.headers.get("X-Forwarded-For", request.remote_addr or "127.0.0.1").split(",")[0].strip(),
            }
        )
    except Exception as exc:
        logger.warning("Audit log write skipped: %s", exc)


def get_current_user() -> Optional[Dict[str, Any]]:
    user_id = session.get("user_id")
    if not user_id:
        return None
    try:
        user = store.get_user_by_id(user_id)
    except AppError:
        return None
    if not user or user.get("status") != "active":
        session.clear()
        return None
    return user


def login_required(api: bool = True):
    def decorator(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            user = get_current_user()
            if not user:
                if api:
                    return jsonify({"error": "Authentication required. Please sign in."}), 401
                return redirect(url_for("login_page", next=request.path))
            return fn(*args, **kwargs)

        return wrapper

    return decorator


def roles_required(*allowed_roles: str, api: bool = True):
    def decorator(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            user = get_current_user()
            if not user:
                if api:
                    return jsonify({"error": "Authentication required. Please sign in."}), 401
                return redirect(url_for("login_page", next=request.path))
            if user.get("role") not in allowed_roles:
                if api:
                    return jsonify({"error": "You do not have permission to perform this action."}), 403
                return render_template("error.html", code=403, title="Access Restricted",
                                       message="Your account role does not have permission to view this portal."), 403
            return fn(*args, **kwargs)

        return wrapper

    return decorator


def check_room_availability(
    room: Dict[str, Any],
    check_in_str: str,
    check_out_str: str,
    guests_count: Optional[int] = None,
    all_bookings: Optional[List[Dict[str, Any]]] = None,
    exclude_booking_id: Optional[str] = None,
) -> Tuple[bool, str]:
    """Checks operational status, guest capacity, and overlapping reservations."""
    if room.get("operational_status") == "maintenance":
        return False, "Room is currently under maintenance."
    if guests_count is not None and int(guests_count) > int(room.get("max_guests", 1)):
        return False, f"Exceeds maximum room occupancy ({room.get('max_guests')} guests)."
    if room.get("operational_status") == "housekeeping" and check_in_str == today_iso():
        return False, "Room is currently in housekeeping preparation for same-day check-in."

    bookings = all_bookings if all_bookings is not None else store.get_bookings_for_room(room["room_id"])
    for b in bookings:
        if b.get("room_id") != room["room_id"]:
            continue
        if exclude_booking_id and b.get("booking_id") == exclude_booking_id:
            continue
        if b.get("status") in ACTIVE_BOOKING_STATUSES and dates_overlap(
            b["check_in"], b["check_out"], check_in_str, check_out_str
        ):
            return False, f"Unavailable ({b['check_in']} to {b['check_out']} reserved)."
    return True, "Available for selected dates."


def get_effective_room_status_today(room: Dict[str, Any], all_bookings: List[Dict[str, Any]]) -> str:
    """Computes live operational display status combining physical status & today's bookings."""
    base_status = room.get("operational_status", "available")
    if base_status in ("maintenance", "housekeeping"):
        return base_status
    today_s = today_iso()
    for b in all_bookings:
        if b.get("room_id") != room["room_id"]:
            continue
        if b.get("status") == "checked_in":
            return "occupied"
    for b in all_bookings:
        if b.get("room_id") != room["room_id"]:
            continue
        if b.get("status") == "confirmed" and b["check_in"] <= today_s < b["check_out"]:
            return "reserved"
    return base_status


# -----------------------------------------------------------------------------
# Template Context Processor & Error Handlers
# -----------------------------------------------------------------------------

@app.context_processor
def inject_globals():
    user = get_current_user()
    return {
        "current_user": sanitize_user(user),
        "app_mode": APP_MODE,
        "currency_symbol": CURRENCY_SYMBOL,
        "hotel_currency": HOTEL_CURRENCY,
        "tax_rate_percent": int(round(HOTEL_TAX_RATE * 100)),
        "aws_region": AWS_REGION,
        "today_date": today_iso(),
        "tomorrow_date": (date.today() + timedelta(days=1)).isoformat(),
        "default_checkout_date": (date.today() + timedelta(days=3)).isoformat(),
    }


@app.errorhandler(AppError)
def handle_app_error(err: AppError):
    if request.path.startswith("/api/"):
        return jsonify({"error": err.message}), err.status_code
    return render_template("error.html", code=err.status_code, title="Request Error", message=err.message), err.status_code


@app.errorhandler(404)
def handle_404(_err):
    if request.path.startswith("/api/"):
        return jsonify({"error": "Endpoint or resource not found."}), 404
    return render_template("error.html", code=404, title="Page Not Found",
                           message="The page you are looking for has moved or does not exist."), 404


@app.errorhandler(500)
def handle_500(err):
    logger.exception("Unhandled server error: %s", err)
    if request.path.startswith("/api/"):
        return jsonify({"error": "An internal server error occurred."}), 500
    return render_template("error.html", code=500, title="Server Error",
                           message="Something unexpected occurred on our end. Please try again."), 500


# -----------------------------------------------------------------------------
# HTML Page Routes
# -----------------------------------------------------------------------------

@app.route("/")
def index():
    rooms = store.list_rooms()
    bookings = store.list_bookings()
    featured = [r for r in rooms if r.get("featured")][:4]
    if len(featured) < 3:
        featured = rooms[:3]
    available_today = sum(1 for r in rooms if get_effective_room_status_today(r, bookings) == "available")
    return render_template(
        "index.html",
        featured_rooms=featured,
        total_rooms=len(rooms),
        available_today=available_today,
        room_types=VALID_ROOM_TYPES,
    )


@app.route("/rooms")
def rooms_page():
    return render_template(
        "rooms.html",
        room_types=VALID_ROOM_TYPES,
        amenities_list=ALLOWED_AMENITIES,
    )


@app.route("/rooms/<room_id>")
def room_detail_page(room_id: str):
    room = store.get_room(room_id)
    if not room:
        return render_template("error.html", code=404, title="Suite Not Found",
                               message="We could not locate that suite in our catalog."), 404
    all_rooms = [r for r in store.list_rooms() if r["room_id"] != room_id][:3]
    return render_template("room_detail.html", room=room, similar_rooms=all_rooms)


@app.route("/bookings")
@login_required(api=False)
def bookings_page():
    return render_template("bookings.html")


@app.route("/login")
def login_page():
    if get_current_user():
        return redirect(url_for("index"))
    return render_template("login.html", next_url=request.args.get("next", ""))


@app.route("/register")
def register_page():
    if get_current_user():
        return redirect(url_for("index"))
    return render_template("register.html")


@app.route("/logout")
def logout_page():
    user = get_current_user()
    if user:
        record_audit(user, "USER_LOGOUT", "user", user["user_id"], f"{user['email']} signed out.")
    session.clear()
    return redirect(url_for("index"))


@app.route("/profile")
@login_required(api=False)
def profile_page():
    return render_template("profile.html")


@app.route("/staff")
@roles_required("staff", "admin", api=False)
def staff_page():
    return render_template(
        "staff.html",
        room_statuses=VALID_ROOM_STATUSES,
        room_types=VALID_ROOM_TYPES,
    )


@app.route("/admin")
@roles_required("admin", api=False)
def admin_page():
    return render_template(
        "admin.html",
        room_types=VALID_ROOM_TYPES,
        room_statuses=VALID_ROOM_STATUSES,
        amenities_list=ALLOWED_AMENITIES,
        valid_roles=VALID_ROLES,
    )


# -----------------------------------------------------------------------------
# REST API: Health & Summary
# -----------------------------------------------------------------------------

@app.route("/api/health", methods=["GET"])
def api_health():
    return jsonify({
        "app": "Blissful Abodes Hotel Booking System",
        "mode": APP_MODE,
        "aws_region": AWS_REGION,
        "sns_configured": bool(SNS_TOPIC_ARN) if APP_MODE == "aws" else False,
        "storage": store.health_info(),
        "timestamp": utc_now_iso(),
    })


@app.route("/api/summary", methods=["GET"])
def api_summary():
    rooms = store.list_rooms()
    bookings = store.list_bookings()
    status_counts = {"available": 0, "occupied": 0, "reserved": 0, "housekeeping": 0, "maintenance": 0}
    for r in rooms:
        eff = get_effective_room_status_today(r, bookings)
        status_counts[eff] = status_counts.get(eff, 0) + 1
    avg_rating = round(sum(float(r.get("rating", 4.8)) for r in rooms) / len(rooms), 1) if rooms else 4.9
    return jsonify({
        "total_rooms": len(rooms),
        "available_today": status_counts["available"],
        "status_counts": status_counts,
        "avg_rating": avg_rating,
        "total_bookings": len(bookings),
        "mode": APP_MODE,
        "currency": HOTEL_CURRENCY,
        "currency_symbol": CURRENCY_SYMBOL,
    })


# -----------------------------------------------------------------------------
# REST API: Authentication & Profile
# -----------------------------------------------------------------------------

@app.route("/api/auth/register", methods=["POST"])
def api_register():
    data = request.get_json(silent=True) or {}
    full_name = safe_str(data.get("full_name"), 100)
    email = validate_email(data.get("email", ""))
    phone = validate_phone(data.get("phone", ""))
    password = str(data.get("password", ""))

    if len(full_name) < 2:
        raise AppError("Please enter your full name.", 400)
    if len(password) < 6:
        raise AppError("Password must be at least 6 characters long.", 400)
    if store.get_user_by_email(email):
        raise AppError("An account with this email already exists. Please sign in.", 409)

    now_iso = utc_now_iso()
    user = {
        "user_id": f"usr-{uuid.uuid4().hex[:10]}",
        "email": email,
        "full_name": full_name,
        "phone": phone,
        "password_hash": generate_password_hash(password),
        "role": "guest",  # Public registrations are always least-privilege guests
        "status": "active",
        "notifications_enabled": True,
        "created_at": now_iso,
        "updated_at": now_iso,
        "last_login": now_iso,
    }
    store.create_user(user)
    session.permanent = True
    session["user_id"] = user["user_id"]

    notifier.send(
        event_type="WELCOME_GUEST",
        recipient_email=email,
        subject="Welcome to Blissful Abodes!",
        message=f"Dear {full_name}, thank you for creating your Blissful Abodes account. "
                "Explore our curated suites and enjoy instant booking confirmations.",
        related_id=user["user_id"],
        user_id=user["user_id"],
    )
    record_audit(user, "USER_REGISTERED", "user", user["user_id"], f"New guest registered: {email}")
    return jsonify({"message": "Account created successfully.", "user": sanitize_user(user)}), 201


@app.route("/api/auth/login", methods=["POST"])
def api_login():
    data = request.get_json(silent=True) or {}
    email = validate_email(data.get("email", ""))
    password = str(data.get("password", ""))

    user = store.get_user_by_email(email)
    if not user or not check_password_hash(user.get("password_hash", ""), password):
        raise AppError("Invalid email or password.", 401)
    if user.get("status") != "active":
        raise AppError("Your account has been deactivated. Please contact the hotel administrator.", 403)

    store.update_user(user["user_id"], {"last_login": utc_now_iso()})
    session.permanent = True
    session["user_id"] = user["user_id"]
    record_audit(user, "USER_LOGIN", "user", user["user_id"], f"{email} signed in ({user['role']}).")
    return jsonify({"message": "Signed in successfully.", "user": sanitize_user(user)})


@app.route("/api/auth/logout", methods=["POST"])
def api_logout():
    user = get_current_user()
    if user:
        record_audit(user, "USER_LOGOUT", "user", user["user_id"], f"{user['email']} signed out.")
    session.clear()
    return jsonify({"message": "Signed out."})


@app.route("/api/auth/me", methods=["GET"])
def api_me():
    user = get_current_user()
    if not user:
        return jsonify({"authenticated": False, "user": None})
    return jsonify({"authenticated": True, "user": sanitize_user(user)})


@app.route("/api/auth/profile", methods=["PUT"])
@login_required()
def api_update_profile():
    user = get_current_user()
    data = request.get_json(silent=True) or {}
    updates: Dict[str, Any] = {}
    if "full_name" in data:
        full_name = safe_str(data.get("full_name"), 100)
        if len(full_name) < 2:
            raise AppError("Full name must be at least 2 characters.", 400)
        updates["full_name"] = full_name
    if "phone" in data:
        updates["phone"] = validate_phone(data.get("phone", ""))
    if "notifications_enabled" in data:
        updates["notifications_enabled"] = bool(data.get("notifications_enabled"))

    updated = store.update_user(user["user_id"], updates)
    record_audit(user, "PROFILE_UPDATED", "user", user["user_id"], "Updated personal profile details.")
    return jsonify({"message": "Profile updated successfully.", "user": sanitize_user(updated)})


@app.route("/api/auth/change-password", methods=["POST"])
@login_required()
def api_change_password():
    user = get_current_user()
    data = request.get_json(silent=True) or {}
    current_pw = str(data.get("current_password", ""))
    new_pw = str(data.get("new_password", ""))
    if not check_password_hash(user.get("password_hash", ""), current_pw):
        raise AppError("Current password is incorrect.", 400)
    if len(new_pw) < 6:
        raise AppError("New password must be at least 6 characters.", 400)
    store.update_user(user["user_id"], {"password_hash": generate_password_hash(new_pw)})
    record_audit(user, "PASSWORD_CHANGED", "user", user["user_id"], "Changed account password.")
    return jsonify({"message": "Password updated successfully."})


# -----------------------------------------------------------------------------
# REST API: Rooms Catalog & Availability
# -----------------------------------------------------------------------------

@app.route("/api/rooms", methods=["GET"])
def api_list_rooms():
    rooms = store.list_rooms()
    all_bookings = store.list_bookings()

    check_in_s = request.args.get("check_in", "").strip()
    check_out_s = request.args.get("check_out", "").strip()
    room_type = request.args.get("room_type", "").strip()
    amenity = request.args.get("amenity", "").strip()
    search = request.args.get("search", "").strip().lower()
    sort_by = request.args.get("sort", "recommended").strip()
    status_filter = request.args.get("status", "").strip().lower()
    available_only = request.args.get("available_only", "false").lower() == "true"

    guests_param = request.args.get("guests", "").strip()
    guests_count = int(guests_param) if guests_param.isdigit() else None
    max_price_param = request.args.get("max_price", "").strip()
    max_price = float(max_price_param) if max_price_param.replace(".", "", 1).isdigit() else None

    date_valid = False
    nights = 1
    if check_in_s and check_out_s:
        ci = parse_iso_date(check_in_s, "check-in date")
        co = parse_iso_date(check_out_s, "check-out date")
        if co <= ci:
            raise AppError("Check-out date must be after check-in date.", 400)
        date_valid = True
        nights = (co - ci).days

    results = []
    for r in rooms:
        if room_type and room_type.lower() != "all" and r.get("room_type") != room_type:
            continue
        if max_price is not None and float(r.get("price_per_night", 0)) > max_price:
            continue
        if guests_count is not None and int(r.get("max_guests", 1)) < guests_count:
            continue
        if amenity and amenity.lower() != "all" and amenity not in r.get("amenities", []):
            continue
        if search:
            blob = f"{r.get('room_number','')} {r.get('name','')} {r.get('room_type','')} {r.get('description','')} {' '.join(r.get('amenities',[]))}".lower()
            if search not in blob:
                continue

        eff_status = get_effective_room_status_today(r, all_bookings)
        if status_filter and status_filter != "all" and eff_status != status_filter:
            continue

        item = dict(r)
        item["effective_status"] = eff_status
        if date_valid:
            is_avail, reason = check_room_availability(r, check_in_s, check_out_s, guests_count, all_bookings)
            item["available_for_dates"] = is_avail
            item["availability_note"] = reason
            item["stay_estimate"] = calculate_price_breakdown(r["price_per_night"], nights)
            if available_only and not is_avail:
                continue
        else:
            item["available_for_dates"] = eff_status == "available"
            item["availability_note"] = "Available today" if eff_status == "available" else f"Currently {eff_status}"
            if available_only and eff_status != "available":
                continue

        results.append(item)

    if sort_by == "price_asc":
        results.sort(key=lambda x: float(x.get("price_per_night", 0)))
    elif sort_by == "price_desc":
        results.sort(key=lambda x: float(x.get("price_per_night", 0)), reverse=True)
    elif sort_by == "rating":
        results.sort(key=lambda x: float(x.get("rating", 0)), reverse=True)
    elif sort_by == "capacity":
        results.sort(key=lambda x: int(x.get("max_guests", 0)), reverse=True)
    else:
        results.sort(key=lambda x: (not x.get("featured", False), int(x.get("floor", 0)), str(x.get("room_number", ""))))

    return jsonify({"rooms": results, "count": len(results), "nights": nights if date_valid else None})


@app.route("/api/rooms/<room_id>", methods=["GET"])
def api_get_room(room_id: str):
    room = store.get_room(room_id)
    if not room:
        raise AppError("Room not found.", 404)
    bookings = store.get_bookings_for_room(room_id)
    eff_status = get_effective_room_status_today(room, bookings)
    # Expose only anonymized occupied date ranges to protect guest privacy
    blocked_ranges = [
        {"check_in": b["check_in"], "check_out": b["check_out"], "status": b["status"]}
        for b in bookings
        if b.get("status") in ACTIVE_BOOKING_STATUSES and b.get("check_out", "") >= today_iso()
    ]
    blocked_ranges.sort(key=lambda x: x["check_in"])
    payload = dict(room)
    payload["effective_status"] = eff_status
    payload["blocked_ranges"] = blocked_ranges
    return jsonify({"room": payload})


@app.route("/api/rooms/<room_id>/availability", methods=["GET"])
def api_check_availability(room_id: str):
    room = store.get_room(room_id)
    if not room:
        raise AppError("Room not found.", 404)
    ci_str = request.args.get("check_in", "").strip()
    co_str = request.args.get("check_out", "").strip()
    ci = parse_iso_date(ci_str, "check-in date")
    co = parse_iso_date(co_str, "check-out date")
    if co <= ci:
        raise AppError("Check-out date must be after check-in date.", 400)
    if ci < date.today():
        raise AppError("Check-in date cannot be in the past.", 400)
    guests_param = request.args.get("guests", "1").strip()
    guests = int(guests_param) if guests_param.isdigit() else 1

    is_avail, reason = check_room_availability(room, ci_str, co_str, guests)
    nights = (co - ci).days
    return jsonify({
        "room_id": room_id,
        "available": is_avail,
        "message": reason,
        "pricing": calculate_price_breakdown(room["price_per_night"], nights),
    })


@app.route("/api/rooms", methods=["POST"])
@roles_required("admin")
def api_create_room():
    user = get_current_user()
    data = request.get_json(silent=True) or {}

    room_number = safe_str(data.get("room_number"), 20)
    name = safe_str(data.get("name"), 120)
    room_type = safe_str(data.get("room_type"), 50)
    description = safe_str(data.get("description"), 600)
    bed_type = safe_str(data.get("bed_type") or "King Bed", 60)
    op_status = safe_str(data.get("operational_status") or "available", 30).lower()

    if not room_number or not name:
        raise AppError("Room number and room name are required.", 400)
    if room_type not in VALID_ROOM_TYPES:
        raise AppError(f"Room type must be one of: {', '.join(VALID_ROOM_TYPES)}.", 400)
    if op_status not in VALID_ROOM_STATUSES:
        raise AppError(f"Status must be one of: {', '.join(VALID_ROOM_STATUSES)}.", 400)

    try:
        floor = int(data.get("floor", 1))
        price_per_night = round(float(data.get("price_per_night", 0)), 2)
        max_guests = int(data.get("max_guests", 2))
        size_sqft = int(data.get("size_sqft", 350))
        rating = max(1.0, min(5.0, float(data.get("rating", 4.8))))
    except (TypeError, ValueError) as exc:
        raise AppError("Floor, price, capacity, size, and rating must be valid numbers.", 400) from exc

    if price_per_night <= 0 or max_guests < 1 or floor < 0:
        raise AppError("Price and guest capacity must be positive values.", 400)

    existing_rooms = store.list_rooms()
    if any(str(r.get("room_number")).lower() == room_number.lower() for r in existing_rooms):
        raise AppError(f"Room number {room_number} already exists.", 409)

    amenities = data.get("amenities", [])
    if isinstance(amenities, str):
        amenities = [a.strip() for a in amenities.split(",") if a.strip()]
    image_url = safe_str(data.get("image_url"), 300) or ROOM_TYPE_DEFAULT_IMAGES.get(room_type, "/static/images/room-deluxe.jpg")

    now_iso = utc_now_iso()
    room = {
        "room_id": f"room-{re.sub(r'[^a-z0-9]', '', room_number.lower())}-{uuid.uuid4().hex[:4]}",
        "room_number": room_number,
        "name": name,
        "room_type": room_type,
        "floor": floor,
        "price_per_night": price_per_night,
        "max_guests": max_guests,
        "bed_type": bed_type,
        "size_sqft": size_sqft,
        "description": description or f"Elegantly appointed {room_type.lower()} offering tranquil comfort at Blissful Abodes.",
        "amenities": amenities,
        "image_url": image_url,
        "operational_status": op_status,
        "rating": round(rating, 1),
        "featured": bool(data.get("featured", False)),
        "created_at": now_iso,
        "updated_at": now_iso,
    }
    store.create_room(room)
    record_audit(user, "ROOM_CREATED", "room", room["room_id"], f"Added Room {room_number} — {name} ({CURRENCY_SYMBOL}{price_per_night}/night).")
    return jsonify({"message": f"Room {room_number} created successfully.", "room": room}), 201


@app.route("/api/rooms/<room_id>", methods=["PUT"])
@roles_required("admin")
def api_update_room(room_id: str):
    user = get_current_user()
    room = store.get_room(room_id)
    if not room:
        raise AppError("Room not found.", 404)
    data = request.get_json(silent=True) or {}
    updates: Dict[str, Any] = {}

    if "room_number" in data:
        rn = safe_str(data["room_number"], 20)
        if not rn:
            raise AppError("Room number cannot be empty.", 400)
        updates["room_number"] = rn
    if "name" in data:
        updates["name"] = safe_str(data["name"], 120)
    if "room_type" in data:
        if data["room_type"] not in VALID_ROOM_TYPES:
            raise AppError("Invalid room type.", 400)
        updates["room_type"] = data["room_type"]
    if "description" in data:
        updates["description"] = safe_str(data["description"], 600)
    if "bed_type" in data:
        updates["bed_type"] = safe_str(data["bed_type"], 60)
    if "operational_status" in data:
        st = safe_str(data["operational_status"], 30).lower()
        if st not in VALID_ROOM_STATUSES:
            raise AppError("Invalid room operational status.", 400)
        updates["operational_status"] = st
    if "floor" in data:
        updates["floor"] = int(data["floor"])
    if "price_per_night" in data:
        p = round(float(data["price_per_night"]), 2)
        if p <= 0:
            raise AppError("Price per night must be greater than zero.", 400)
        updates["price_per_night"] = p
    if "max_guests" in data:
        g = int(data["max_guests"])
        if g < 1:
            raise AppError("Guest capacity must be at least 1.", 400)
        updates["max_guests"] = g
    if "size_sqft" in data:
        updates["size_sqft"] = int(data["size_sqft"])
    if "rating" in data:
        updates["rating"] = round(max(1.0, min(5.0, float(data["rating"]))), 1)
    if "featured" in data:
        updates["featured"] = bool(data["featured"])
    if "image_url" in data and safe_str(data["image_url"]):
        updates["image_url"] = safe_str(data["image_url"], 300)
    if "amenities" in data:
        am = data["amenities"]
        if isinstance(am, str):
            am = [a.strip() for a in am.split(",") if a.strip()]
        updates["amenities"] = am

    updated = store.update_room(room_id, updates)
    record_audit(user, "ROOM_UPDATED", "room", room_id, f"Updated Room {updated['room_number']} details.")
    return jsonify({"message": f"Room {updated['room_number']} updated.", "room": updated})


@app.route("/api/rooms/<room_id>/status", methods=["PATCH"])
@roles_required("staff", "admin")
def api_update_room_status(room_id: str):
    user = get_current_user()
    room = store.get_room(room_id)
    if not room:
        raise AppError("Room not found.", 404)
    data = request.get_json(silent=True) or {}
    new_status = safe_str(data.get("operational_status"), 30).lower()
    note = safe_str(data.get("note"), 250)
    if new_status not in VALID_ROOM_STATUSES:
        raise AppError(f"Status must be one of: {', '.join(VALID_ROOM_STATUSES)}.", 400)

    old_status = room.get("operational_status")
    updated = store.update_room(room_id, {"operational_status": new_status})
    record_audit(
        user, "ROOM_STATUS_UPDATED", "room", room_id,
        f"Room {room['room_number']} status: {old_status} → {new_status}." + (f" Note: {note}" if note else ""),
    )
    notif = notifier.send(
        event_type="ROOM_STATUS_CHANGED",
        recipient_email="staff@blissfulabodes.com",
        subject=f"Room {room['room_number']} Status Updated to {new_status.title()}",
        message=f"Room {room['room_number']} ({room['name']}) changed from {old_status} to {new_status} by {user['full_name']}."
                + (f" Note: {note}" if note else ""),
        related_id=room_id,
        user_id=user["user_id"],
    )
    return jsonify({"message": f"Room {room['room_number']} set to {new_status}.", "room": updated, "notification": notif})


@app.route("/api/rooms/<room_id>", methods=["DELETE"])
@roles_required("admin")
def api_delete_room(room_id: str):
    user = get_current_user()
    room = store.get_room(room_id)
    if not room:
        raise AppError("Room not found.", 404)
    active_bookings = [
        b for b in store.get_bookings_for_room(room_id)
        if b.get("status") in ACTIVE_BOOKING_STATUSES and b.get("check_out", "") >= today_iso()
    ]
    if active_bookings:
        raise AppError(
            f"Cannot delete Room {room['room_number']} because it has {len(active_bookings)} active/upcoming booking(s).",
            409,
        )
    store.delete_room(room_id)
    record_audit(user, "ROOM_DELETED", "room", room_id, f"Deleted Room {room['room_number']} ({room['name']}).")
    return jsonify({"message": f"Room {room['room_number']} deleted."})


# -----------------------------------------------------------------------------
# REST API: Bookings (Online Guest & Staff Walk-in)
# -----------------------------------------------------------------------------

@app.route("/api/bookings", methods=["GET"])
@login_required()
def api_list_bookings():
    user = get_current_user()
    if user["role"] in ("staff", "admin"):
        bookings = store.list_bookings()
    else:
        bookings = store.get_bookings_for_user(user["user_id"])

    status_filter = request.args.get("status", "").strip().lower()
    search = request.args.get("search", "").strip().lower()
    date_filter = request.args.get("date", "").strip()

    filtered = []
    for b in bookings:
        if status_filter and status_filter != "all" and b.get("status") != status_filter:
            continue
        if date_filter and not (b.get("check_in", "") <= date_filter <= b.get("check_out", "")):
            continue
        if search:
            blob = f"{b.get('confirmation_code','')} {b.get('guest_name','')} {b.get('guest_email','')} {b.get('room_number','')} {b.get('room_name','')}".lower()
            if search not in blob:
                continue
        filtered.append(b)
    return jsonify({"bookings": filtered, "count": len(filtered)})


@app.route("/api/bookings/<booking_id>", methods=["GET"])
@login_required()
def api_get_booking(booking_id: str):
    user = get_current_user()
    booking = store.get_booking(booking_id)
    if not booking:
        raise AppError("Booking not found.", 404)
    if user["role"] not in ("staff", "admin") and booking.get("user_id") != user["user_id"]:
        raise AppError("You do not have access to this reservation.", 403)
    return jsonify({"booking": booking})


@app.route("/api/bookings", methods=["POST"])
@login_required()
def api_create_booking():
    user = get_current_user()
    data = request.get_json(silent=True) or {}

    room_id = safe_str(data.get("room_id"), 60)
    if not room_id:
        raise AppError("Please select a room.", 400)
    room = store.get_room(room_id)
    if not room:
        raise AppError("Selected room does not exist.", 404)

    ci_str = safe_str(data.get("check_in"), 20)
    co_str = safe_str(data.get("check_out"), 20)
    ci = parse_iso_date(ci_str, "check-in date")
    co = parse_iso_date(co_str, "check-out date")
    if ci < date.today():
        raise AppError("Check-in date cannot be in the past.", 400)
    if co <= ci:
        raise AppError("Check-out date must be at least 1 night after check-in.", 400)
    nights = (co - ci).days
    if nights > 30:
        raise AppError("Maximum online stay length is 30 nights. Please contact front desk for extended stays.", 400)

    try:
        guests_count = int(data.get("guests_count", 1))
    except (TypeError, ValueError) as exc:
        raise AppError("Guest count must be a valid number.", 400) from exc
    if guests_count < 1:
        raise AppError("At least 1 guest is required.", 400)

    is_avail, reason = check_room_availability(room, ci_str, co_str, guests_count)
    if not is_avail:
        raise AppError(reason, 409)

    is_walk_in = user["role"] in ("staff", "admin") and data.get("booking_source") == "walk_in"
    guest_name = safe_str(data.get("guest_name") or user["full_name"], 100)
    guest_email = validate_email(data.get("guest_email") or user["email"])
    guest_phone = validate_phone(data.get("guest_phone") or user.get("phone") or "9999999999")
    special_requests = safe_str(data.get("special_requests"), 400)
    payment_status = safe_str(data.get("payment_status") or "paid", 20).lower()
    if payment_status not in VALID_PAYMENT_STATUSES:
        payment_status = "paid"

    pricing = calculate_price_breakdown(room["price_per_night"], nights)
    now_iso = utc_now_iso()
    confirmation_code = generate_confirmation_code()

    booking = {
        "booking_id": f"bkg-{uuid.uuid4().hex[:10]}",
        "confirmation_code": confirmation_code,
        "user_id": user["user_id"] if not is_walk_in else safe_str(data.get("user_id") or user["user_id"], 60),
        "room_id": room["room_id"],
        "room_number": room["room_number"],
        "room_name": room["name"],
        "room_type": room["room_type"],
        "guest_name": guest_name,
        "guest_email": guest_email,
        "guest_phone": guest_phone,
        "check_in": ci_str,
        "check_out": co_str,
        "nights": nights,
        "guests_count": guests_count,
        "price_per_night": pricing["price_per_night"],
        "base_amount": pricing["base_amount"],
        "taxes": pricing["taxes"],
        "total_amount": pricing["total_amount"],
        "special_requests": special_requests,
        "status": "confirmed",
        "payment_status": payment_status,
        "booking_source": "walk_in" if is_walk_in else "online",
        "created_by": user["user_id"],
        "created_at": now_iso,
        "updated_at": now_iso,
    }
    store.create_booking(booking)

    notif = notifier.send(
        event_type="BOOKING_CONFIRMED",
        recipient_email=guest_email,
        subject=f"Booking Confirmed — {confirmation_code} ({room['name']})",
        message=(
            f"Dear {guest_name}, your reservation at Blissful Abodes is confirmed!\n"
            f"Confirmation Code: {confirmation_code}\n"
            f"Suite: Room {room['room_number']} — {room['name']}\n"
            f"Dates: {ci_str} to {co_str} ({nights} night{'s' if nights != 1 else ''})\n"
            f"Guests: {guests_count}\n"
            f"Total Amount: {CURRENCY_SYMBOL}{pricing['total_amount']:,.2f} (incl. taxes)"
        ),
        related_id=booking["booking_id"],
        user_id=booking["user_id"],
    )
    record_audit(
        user, "BOOKING_CREATED", "booking", booking["booking_id"],
        f"{confirmation_code} — Room {room['room_number']} ({ci_str} to {co_str}) for {guest_name} [{booking['booking_source']}].",
    )
    return jsonify({
        "message": f"Booking confirmed! Confirmation code: {confirmation_code}",
        "booking": booking,
        "notification": notif,
    }), 201


@app.route("/api/bookings/<booking_id>/status", methods=["PATCH"])
@roles_required("staff", "admin")
def api_update_booking_status(booking_id: str):
    user = get_current_user()
    booking = store.get_booking(booking_id)
    if not booking:
        raise AppError("Booking not found.", 404)
    data = request.get_json(silent=True) or {}
    new_status = safe_str(data.get("status"), 30).lower()
    if new_status not in VALID_BOOKING_STATUSES:
        raise AppError(f"Status must be one of: {', '.join(VALID_BOOKING_STATUSES)}.", 400)

    old_status = booking["status"]
    updates: Dict[str, Any] = {"status": new_status}
    if "payment_status" in data and data["payment_status"] in VALID_PAYMENT_STATUSES:
        updates["payment_status"] = data["payment_status"]

    event_type = "BOOKING_UPDATED"
    subject = f"Reservation {booking['confirmation_code']} Updated"
    message = f"Your booking {booking['confirmation_code']} status changed from {old_status} to {new_status}."

    if new_status == "checked_in":
        store.update_room(booking["room_id"], {"operational_status": "occupied"})
        event_type = "CHECK_IN"
        subject = f"Welcome to Blissful Abodes — Room {booking['room_number']} Checked In"
        message = (
            f"Welcome {booking['guest_name']}! You have been checked into Room {booking['room_number']} "
            f"({booking['room_name']}). Check-out is scheduled for {booking['check_out']}."
        )
    elif new_status == "checked_out":
        store.update_room(booking["room_id"], {"operational_status": "housekeeping"})
        updates["payment_status"] = "paid"
        event_type = "CHECK_OUT"
        subject = f"Thank You for Staying — {booking['confirmation_code']}"
        message = (
            f"Thank you for staying with Blissful Abodes, {booking['guest_name']}. "
            f"Room {booking['room_number']} is now checked out and queued for housekeeping."
        )
    elif new_status == "cancelled":
        if booking.get("payment_status") == "paid":
            updates["payment_status"] = "refunded"
        if old_status == "checked_in":
            store.update_room(booking["room_id"], {"operational_status": "housekeeping"})
        event_type = "BOOKING_CANCELLED"
        subject = f"Booking Cancelled — {booking['confirmation_code']}"
        message = f"Reservation {booking['confirmation_code']} for Room {booking['room_number']} has been cancelled."

    updated = store.update_booking(booking_id, updates)
    notif = notifier.send(
        event_type=event_type,
        recipient_email=booking["guest_email"],
        subject=subject,
        message=message,
        related_id=booking_id,
        user_id=booking.get("user_id", ""),
    )
    record_audit(
        user, f"BOOKING_{new_status.upper()}", "booking", booking_id,
        f"{booking['confirmation_code']} changed from {old_status} to {new_status}.",
    )
    return jsonify({"message": f"Booking updated to {new_status.replace('_', ' ')}.", "booking": updated, "notification": notif})


@app.route("/api/bookings/<booking_id>/cancel", methods=["POST"])
@login_required()
def api_cancel_booking(booking_id: str):
    user = get_current_user()
    booking = store.get_booking(booking_id)
    if not booking:
        raise AppError("Booking not found.", 404)
    if user["role"] not in ("staff", "admin") and booking.get("user_id") != user["user_id"]:
        raise AppError("You cannot cancel another guest's booking.", 403)
    if booking.get("status") in ("cancelled", "checked_out"):
        raise AppError(f"Cannot cancel a booking that is already {booking['status'].replace('_', ' ')}.", 400)
    if booking.get("status") == "checked_in" and user["role"] == "guest":
        raise AppError("Please contact the Front Desk to check out or modify an active stay.", 400)

    updates: Dict[str, Any] = {
        "status": "cancelled",
        "payment_status": "refunded" if booking.get("payment_status") == "paid" else "pending",
    }
    updated = store.update_booking(booking_id, updates)
    if booking.get("status") == "checked_in":
        store.update_room(booking["room_id"], {"operational_status": "housekeeping"})

    notif = notifier.send(
        event_type="BOOKING_CANCELLED",
        recipient_email=booking["guest_email"],
        subject=f"Booking Cancelled — {booking['confirmation_code']}",
        message=(
            f"Dear {booking['guest_name']}, your booking {booking['confirmation_code']} "
            f"for Room {booking['room_number']} ({booking['check_in']} to {booking['check_out']}) "
            f"has been cancelled. Payment status: {updates['payment_status']}."
        ),
        related_id=booking_id,
        user_id=booking.get("user_id", ""),
    )
    record_audit(
        user, "BOOKING_CANCELLED", "booking", booking_id,
        f"Cancelled {booking['confirmation_code']} (Room {booking['room_number']}).",
    )
    return jsonify({"message": f"Booking {booking['confirmation_code']} cancelled.", "booking": updated, "notification": notif})


@app.route("/api/bookings/export", methods=["GET"])
@roles_required("admin")
def api_export_bookings():
    bookings = store.list_bookings()
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow([
        "Confirmation Code", "Guest Name", "Guest Email", "Room Number", "Room Name",
        "Check-In", "Check-Out", "Nights", "Guests", "Total Amount", "Status", "Payment", "Source", "Created At",
    ])
    for b in bookings:
        writer.writerow([
            b.get("confirmation_code"), b.get("guest_name"), b.get("guest_email"),
            b.get("room_number"), b.get("room_name"), b.get("check_in"), b.get("check_out"),
            b.get("nights"), b.get("guests_count"), b.get("total_amount"), b.get("status"),
            b.get("payment_status"), b.get("booking_source"), b.get("created_at"),
        ])
    return Response(
        buf.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=blissful_abodes_bookings.csv"},
    )


# -----------------------------------------------------------------------------
# REST API: Staff Operations Overview
# -----------------------------------------------------------------------------

@app.route("/api/staff/overview", methods=["GET"])
@roles_required("staff", "admin")
def api_staff_overview():
    rooms = store.list_rooms()
    bookings = store.list_bookings()
    today_s = today_iso()

    counts = {"total": len(rooms), "available": 0, "occupied": 0, "reserved": 0, "housekeeping": 0, "maintenance": 0}
    room_matrix = []
    for r in rooms:
        eff = get_effective_room_status_today(r, bookings)
        counts[eff] = counts.get(eff, 0) + 1
        active_bkg = next(
            (b for b in bookings if b.get("room_id") == r["room_id"] and b.get("status") == "checked_in"),
            None,
        ) or next(
            (b for b in bookings if b.get("room_id") == r["room_id"] and b.get("status") == "confirmed"
             and b["check_in"] <= today_s < b["check_out"]),
            None,
        )
        room_matrix.append({
            **r,
            "effective_status": eff,
            "current_guest": active_bkg["guest_name"] if active_bkg else None,
            "current_booking_id": active_bkg["booking_id"] if active_bkg else None,
            "current_confirmation": active_bkg["confirmation_code"] if active_bkg else None,
            "current_checkout": active_bkg["check_out"] if active_bkg else None,
        })

    arrivals_today = [b for b in bookings if b.get("status") == "confirmed" and b.get("check_in") == today_s]
    departures_today = [b for b in bookings if b.get("status") == "checked_in" and b.get("check_out") <= today_s]
    in_house = [b for b in bookings if b.get("status") == "checked_in"]
    occupancy_pct = round(((counts["occupied"] + counts["reserved"]) / len(rooms)) * 100, 1) if rooms else 0.0

    return jsonify({
        "counts": counts,
        "occupancy_rate": occupancy_pct,
        "room_matrix": room_matrix,
        "arrivals_today": arrivals_today,
        "departures_today": departures_today,
        "in_house": in_house,
        "today": today_s,
    })


# -----------------------------------------------------------------------------
# REST API: Admin Analytics, RBAC Users, Audit Logs & System Info
# -----------------------------------------------------------------------------

@app.route("/api/admin/analytics", methods=["GET"])
@roles_required("admin")
def api_admin_analytics():
    rooms = store.list_rooms()
    bookings = store.list_bookings()
    users = store.list_users()
    notifications = store.list_notifications(limit=500)

    paid_bookings = [b for b in bookings if b.get("status") in ("confirmed", "checked_in", "checked_out") and b.get("payment_status") != "refunded"]
    total_revenue = round(sum(float(b.get("total_amount", 0)) for b in paid_bookings), 2)
    total_nights_sold = sum(int(b.get("nights", 0)) for b in paid_bookings)
    adr = round(total_revenue / total_nights_sold, 2) if total_nights_sold else 0.0

    status_breakdown = {s: 0 for s in VALID_BOOKING_STATUSES}
    for b in bookings:
        st = b.get("status", "confirmed")
        status_breakdown[st] = status_breakdown.get(st, 0) + 1

    rev_by_type: Dict[str, float] = {rt: 0.0 for rt in VALID_ROOM_TYPES}
    count_by_type: Dict[str, int] = {rt: 0 for rt in VALID_ROOM_TYPES}
    room_lookup = {r["room_id"]: r for r in rooms}
    for b in paid_bookings:
        rt = b.get("room_type") or room_lookup.get(b.get("room_id"), {}).get("room_type", "Standard")
        rev_by_type[rt] = round(rev_by_type.get(rt, 0.0) + float(b.get("total_amount", 0)), 2)
        count_by_type[rt] = count_by_type.get(rt, 0) + 1

    room_status_counts = {"available": 0, "occupied": 0, "reserved": 0, "housekeeping": 0, "maintenance": 0}
    for r in rooms:
        eff = get_effective_room_status_today(r, bookings)
        room_status_counts[eff] = room_status_counts.get(eff, 0) + 1

    occupancy_rate = round(
        ((room_status_counts["occupied"] + room_status_counts["reserved"]) / len(rooms)) * 100, 1
    ) if rooms else 0.0

    role_counts = {role: 0 for role in VALID_ROLES}
    for u in users:
        role_counts[u.get("role", "guest")] = role_counts.get(u.get("role", "guest"), 0) + 1

    return jsonify({
        "kpis": {
            "total_revenue": total_revenue,
            "adr": adr,
            "occupancy_rate": occupancy_rate,
            "total_bookings": len(bookings),
            "active_bookings": status_breakdown["confirmed"] + status_breakdown["checked_in"],
            "total_rooms": len(rooms),
            "total_users": len(users),
            "total_nights_sold": total_nights_sold,
            "notifications_count": len(notifications),
            "currency_symbol": CURRENCY_SYMBOL,
        },
        "booking_status_breakdown": status_breakdown,
        "room_status_counts": room_status_counts,
        "revenue_by_room_type": [
            {"room_type": rt, "revenue": rev_by_type.get(rt, 0.0), "bookings": count_by_type.get(rt, 0)}
            for rt in VALID_ROOM_TYPES
        ],
        "role_counts": role_counts,
    })


@app.route("/api/admin/users", methods=["GET"])
@roles_required("admin")
def api_admin_list_users():
    users = store.list_users()
    role_filter = request.args.get("role", "").strip().lower()
    search = request.args.get("search", "").strip().lower()
    filtered = []
    for u in users:
        if role_filter and role_filter != "all" and u.get("role") != role_filter:
            continue
        if search:
            blob = f"{u.get('full_name','')} {u.get('email','')} {u.get('phone','')} {u.get('role','')}".lower()
            if search not in blob:
                continue
        filtered.append(sanitize_user(u))
    return jsonify({"users": filtered, "count": len(filtered)})


@app.route("/api/admin/users", methods=["POST"])
@roles_required("admin")
def api_admin_create_user():
    admin = get_current_user()
    data = request.get_json(silent=True) or {}
    full_name = safe_str(data.get("full_name"), 100)
    email = validate_email(data.get("email", ""))
    phone = validate_phone(data.get("phone", ""))
    role = safe_str(data.get("role") or "staff", 20).lower()
    password = str(data.get("password") or "")

    if role not in VALID_ROLES:
        raise AppError(f"Role must be one of: {', '.join(VALID_ROLES)}.", 400)
    if len(full_name) < 2:
        raise AppError("Full name is required.", 400)
    if len(password) < 6:
        raise AppError("Initial password must be at least 6 characters.", 400)
    if store.get_user_by_email(email):
        raise AppError("A user with this email already exists.", 409)

    now_iso = utc_now_iso()
    new_user = {
        "user_id": f"usr-{uuid.uuid4().hex[:10]}",
        "email": email,
        "full_name": full_name,
        "phone": phone,
        "password_hash": generate_password_hash(password),
        "role": role,
        "status": "active",
        "notifications_enabled": True,
        "created_at": now_iso,
        "updated_at": now_iso,
        "last_login": "",
    }
    store.create_user(new_user)
    notifier.send(
        event_type="ROLE_UPDATED",
        recipient_email=email,
        subject=f"Your Blissful Abodes Account ({role.title()})",
        message=f"Welcome {full_name}! An administrator has provisioned your {role.upper()} account on Blissful Abodes.",
        related_id=new_user["user_id"],
        user_id=new_user["user_id"],
    )
    record_audit(admin, "USER_CREATED", "user", new_user["user_id"], f"Created {role} account for {email}.")
    return jsonify({"message": f"User {full_name} created as {role}.", "user": sanitize_user(new_user)}), 201


@app.route("/api/admin/users/<user_id>", methods=["PUT"])
@roles_required("admin")
def api_admin_update_user(user_id: str):
    admin = get_current_user()
    target = store.get_user_by_id(user_id)
    if not target:
        raise AppError("User not found.", 404)
    data = request.get_json(silent=True) or {}
    updates: Dict[str, Any] = {}

    if "full_name" in data:
        updates["full_name"] = safe_str(data["full_name"], 100)
    if "phone" in data:
        updates["phone"] = validate_phone(data["phone"])
    if "role" in data:
        new_role = safe_str(data["role"], 20).lower()
        if new_role not in VALID_ROLES:
            raise AppError("Invalid role.", 400)
        if user_id == admin["user_id"] and new_role != "admin":
            raise AppError("You cannot remove your own Administrator role.", 400)
        updates["role"] = new_role
    if "status" in data:
        new_status = safe_str(data["status"], 20).lower()
        if new_status not in VALID_USER_STATUSES:
            raise AppError("Invalid account status.", 400)
        if user_id == admin["user_id"] and new_status != "active":
            raise AppError("You cannot deactivate your own active Admin account.", 400)
        updates["status"] = new_status

    role_changed = "role" in updates and updates["role"] != target.get("role")
    updated = store.update_user(user_id, updates)

    if role_changed:
        notifier.send(
            event_type="ROLE_UPDATED",
            recipient_email=target["email"],
            subject="Your Blissful Abodes Access Role Was Updated",
            message=(
                f"Dear {target['full_name']}, your role has been changed from "
                f"{target['role'].upper()} to {updates['role'].upper()} by {admin['full_name']}."
            ),
            related_id=user_id,
            user_id=user_id,
        )
    record_audit(
        admin, "USER_UPDATED", "user", user_id,
        f"Updated {target['email']}: role={updated['role']}, status={updated['status']}.",
    )
    return jsonify({"message": f"Updated {updated['full_name']}.", "user": sanitize_user(updated)})


@app.route("/api/admin/users/<user_id>", methods=["DELETE"])
@roles_required("admin")
def api_admin_delete_user(user_id: str):
    admin = get_current_user()
    if user_id == admin["user_id"]:
        raise AppError("You cannot delete your own active Admin account.", 400)
    target = store.get_user_by_id(user_id)
    if not target:
        raise AppError("User not found.", 404)
    store.delete_user(user_id)
    record_audit(admin, "USER_DELETED", "user", user_id, f"Deleted user account {target['email']} ({target['role']}).")
    return jsonify({"message": f"Account {target['email']} deleted."})


@app.route("/api/admin/audit-logs", methods=["GET"])
@roles_required("admin")
def api_admin_audit_logs():
    limit = min(200, max(10, int(request.args.get("limit", 60))))
    return jsonify({"logs": store.list_audit_logs(limit=limit)})


@app.route("/api/admin/system-info", methods=["GET"])
@roles_required("admin")
def api_admin_system_info():
    return jsonify({
        "app_mode": APP_MODE,
        "aws_region": AWS_REGION,
        "tables": TABLE_NAMES,
        "sns_topic_configured": bool(SNS_TOPIC_ARN),
        "sns_topic_arn": SNS_TOPIC_ARN if SNS_TOPIC_ARN else "Not configured (Local Simulation active)",
        "auth_model": "AWS IAM Role / EC2 Instance Profile (Boto3 Default Provider Chain)" if APP_MODE == "aws" else "Local JSON Demo Mode (No AWS credentials required)",
        "storage_health": store.health_info(),
        "tax_rate": HOTEL_TAX_RATE,
        "currency": HOTEL_CURRENCY,
    })


# -----------------------------------------------------------------------------
# REST API: Notifications (Amazon SNS / Local Simulation)
# -----------------------------------------------------------------------------

@app.route("/api/notifications", methods=["GET"])
@login_required()
def api_list_notifications():
    user = get_current_user()
    limit = min(200, max(10, int(request.args.get("limit", 50))))
    if user["role"] in ("staff", "admin"):
        items = store.list_notifications(limit=limit)
    else:
        items = store.list_notifications(limit=limit, user_id=user["user_id"])
    return jsonify({"notifications": items, "count": len(items), "mode": APP_MODE})


@app.route("/api/notifications/broadcast", methods=["POST"])
@roles_required("staff", "admin")
def api_broadcast_notification():
    user = get_current_user()
    data = request.get_json(silent=True) or {}
    subject = safe_str(data.get("subject"), 100)
    message = safe_str(data.get("message"), 1000)
    recipient = safe_str(data.get("recipient_email") or "all-guests@blissfulabodes.com", 120)
    if not subject or not message:
        raise AppError("Subject and message are required.", 400)

    notif = notifier.send(
        event_type="ADMIN_BROADCAST",
        recipient_email=recipient,
        subject=subject,
        message=message,
        related_id="broadcast",
        user_id=user["user_id"],
    )
    record_audit(user, "SNS_BROADCAST", "notification", notif["notification_id"], f"Sent broadcast: {subject}")
    return jsonify({"message": "Notification dispatched successfully.", "notification": notif}), 201


# -----------------------------------------------------------------------------
# Application Entry Point
# -----------------------------------------------------------------------------

if __name__ == "__main__":
    port = int(os.getenv("PORT", "5000"))
    debug = os.getenv("FLASK_DEBUG", "false").lower() == "true"
    host = os.getenv("HOST", "0.0.0.0" if APP_MODE == "aws" else "127.0.0.1")
    logger.info("Starting Blissful Abodes on http://%s:%s (mode=%s)", host, port, APP_MODE)
    app.run(host=host, port=port, debug=debug)
