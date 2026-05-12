import os
import pytest
import requests
from dotenv import load_dotenv
import urllib3

load_dotenv()

# Suppress SSL warnings for self-signed certificates (dev/testing)
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# ==================== GLOBAL CONFIGURATION ====================
BASE_URL = os.getenv("BASE_URL", "https://devsfit.vvdntech.com/api-node")
AUTH_TOKEN = os.getenv("AUTH_TOKEN", "")
VERIFY_SSL = os.getenv("VERIFY_SSL", "false").lower() == "true"

COMMON_HEADERS = {
    "Content-Type": "application/json"
}

# ==================== TEST FUNCTIONS ====================
def test_tc001_positive_get_unit_test_filenames_with_valid_ids_and_token():
    """TC001: Positive - Get Unit Test Filenames with Valid IDs and Token | Expected: 200"""
    url = f"{BASE_URL}/unittestcases"
    headers = {**COMMON_HEADERS, "Authorization": "Bearer " + AUTH_TOKEN}
    params = {
      "userId": "user_abc123",
      "projectId": "proj_xyz456"
    }
    response = requests.get(url, headers=headers, params=params, verify=VERIFY_SSL)
    assert response.status_code == 200, f"Expected 200, got {response.status_code} | {response.text[:200]}"
    response_data = response.json()
    assert "success" in response_data
    assert "message" in response_data
    assert "data" in response_data
    assert isinstance(response_data.get("data"), dict)
    assert "userId" in response_data.get("data", {})
    assert "projectId" in response_data.get("data", {})
    assert "filenames" in response_data.get("data", {})
    assert isinstance(response_data.get("data", {}).get("filenames"), list)

def test_tc002_negative_missing_userid_query_parameter():
    """TC002: Negative - Missing userId Query Parameter | Expected: 400"""
    url = f"{BASE_URL}/unittestcases"
    headers = {**COMMON_HEADERS, "Authorization": "Bearer " + AUTH_TOKEN}
    params = {
      "projectId": "proj_xyz456"
    }
    response = requests.get(url, headers=headers, params=params, verify=VERIFY_SSL)
    assert response.status_code == 400, f"Expected 400, got {response.status_code} | {response.text[:200]}"
    response_data = response.json()
    assert "success" in response_data
    assert "message" in response_data

def test_tc003_negative_missing_projectid_query_parameter():
    """TC003: Negative - Missing projectId Query Parameter | Expected: 400"""
    url = f"{BASE_URL}/unittestcases"
    headers = {**COMMON_HEADERS, "Authorization": "Bearer " + AUTH_TOKEN}
    params = {
      "userId": "user_abc123"
    }
    response = requests.get(url, headers=headers, params=params, verify=VERIFY_SSL)
    assert response.status_code == 400, f"Expected 400, got {response.status_code} | {response.text[:200]}"
    response_data = response.json()
    assert "success" in response_data
    assert "message" in response_data

def test_tc004_negative_missing_both_required_query_parameters():
    """TC004: Negative - Missing Both Required Query Parameters | Expected: 400"""
    url = f"{BASE_URL}/unittestcases"
    headers = {**COMMON_HEADERS, "Authorization": "Bearer " + AUTH_TOKEN}
    params = {}
    response = requests.get(url, headers=headers, params=params, verify=VERIFY_SSL)
    assert response.status_code == 400, f"Expected 400, got {response.status_code} | {response.text[:200]}"
    response_data = response.json()
    assert "success" in response_data
    assert "message" in response_data

def test_tc005_negative_empty_string_for_userid():
    """TC005: Negative - Empty String for userId | Expected: 400"""
    url = f"{BASE_URL}/unittestcases"
    headers = {**COMMON_HEADERS, "Authorization": "Bearer " + AUTH_TOKEN}
    params = {
      "userId": "",
      "projectId": "proj_xyz456"
    }
    response = requests.get(url, headers=headers, params=params, verify=VERIFY_SSL)
    assert response.status_code == 400, f"Expected 400, got {response.status_code} | {response.text[:200]}"
    response_data = response.json()
    assert "success" in response_data
    assert "message" in response_data

def test_tc006_negative_data_not_found_for_valid_ids():
    """TC006: Negative - Data Not Found for Valid IDs | Expected: 404"""
    url = f"{BASE_URL}/unittestcases"
    headers = {**COMMON_HEADERS, "Authorization": "Bearer " + AUTH_TOKEN}
    params = {
      "userId": "user_abc123",
      "projectId": "proj_nonexistent_789"
    }
    response = requests.get(url, headers=headers, params=params, verify=VERIFY_SSL)
    assert response.status_code == 404, f"Expected 404, got {response.status_code} | {response.text[:200]}"
    response_data = response.json()
    assert "success" in response_data
    assert "message" in response_data

def test_tc007_security_missing_authorization_header():
    """TC007: Security - Missing Authorization Header | Expected: 401"""
    url = f"{BASE_URL}/unittestcases"
    headers = {**COMMON_HEADERS}
    params = {
      "userId": "user_abc123",
      "projectId": "proj_xyz456"
    }
    response = requests.get(url, headers=headers, params=params, verify=VERIFY_SSL)
    assert response.status_code == 401, f"Expected 401, got {response.status_code} | {response.text[:200]}"
    response_data = response.json()
    assert "success" in response_data
    assert "message" in response_data

def test_tc008_security_invalid_jwt_token():
    """TC008: Security - Invalid JWT Token | Expected: 401"""
    url = f"{BASE_URL}/unittestcases"
    headers = {**COMMON_HEADERS, "Authorization": "Bearer invalid_token_xyz"}
    params = {
      "userId": "user_abc123",
      "projectId": "proj_xyz456"
    }
    response = requests.get(url, headers=headers, params=params, verify=VERIFY_SSL)
    assert response.status_code == 401, f"Expected 401, got {response.status_code} | {response.text[:200]}"
    response_data = response.json()
    assert "success" in response_data
    assert "message" in response_data

def test_tc009_security_expired_jwt_token():
    """TC009: Security - Expired JWT Token | Expected: 401"""
    url = f"{BASE_URL}/unittestcases"
    headers = {**COMMON_HEADERS}
    headers["Authorization"] = "Bearer expired_token_xyz"
    params = {
      "userId": "user_abc123",
      "projectId": "proj_xyz456"
    }
    response = requests.get(url, headers=headers, params=params, verify=VERIFY_SSL)
    assert response.status_code == 401, f"Expected 401, got {response.status_code} | {response.text[:200]}"
    response_data = response.json()
    assert "success" in response_data
    assert "message" in response_data

def test_tc010_security_malformed_authorization_header_no_bearer_prefix():
    """TC010: Security - Malformed Authorization Header (No 'Bearer' Prefix) | Expected: 401"""
    url = f"{BASE_URL}/unittestcases"
    headers = {**COMMON_HEADERS}
    headers["Authorization"] = AUTH_TOKEN
    params = {
      "userId": "user_abc123",
      "projectId": "proj_xyz456"
    }
    response = requests.get(url, headers=headers, params=params, verify=VERIFY_SSL)
    assert response.status_code == 401, f"Expected 401, got {response.status_code} | {response.text[:200]}"
    response_data = response.json()
    assert "success" in response_data
    assert "message" in response_data

def test_tc011_negative_whitespace_only_projectid():
    """TC011: Negative - Whitespace-only projectId | Expected: 400"""
    url = f"{BASE_URL}/unittestcases"
    headers = {**COMMON_HEADERS}
    headers["Authorization"] = "Bearer " + AUTH_TOKEN
    params = {
      "userId": "user_abc123",
      "projectId": "   "
    }
    response = requests.get(url, headers=headers, params=params, verify=VERIFY_SSL)
    assert response.status_code == 400, f"Expected 400, got {response.status_code} | {response.text[:200]}"
    response_data = response.json()
    assert "success" in response_data
    assert "message" in response_data

def test_tc012_data_integrity_verify_response_schema():
    """TC012: Data Integrity - Verify Response Schema | Expected: 200"""
    url = f"{BASE_URL}/unittestcases"
    headers = {**COMMON_HEADERS}
    headers["Authorization"] = "Bearer " + AUTH_TOKEN
    params = {
      "userId": "user_abc123",
      "projectId": "proj_xyz456"
    }
    response = requests.get(url, headers=headers, params=params, verify=VERIFY_SSL)
    assert response.status_code == 200, f"Expected 200, got {response.status_code} | {response.text[:200]}"
    response_data = response.json()
    assert "success" in response_data
    assert isinstance(response_data.get("success"), bool)
    assert "message" in response_data
    assert isinstance(response_data.get("message"), str)
    assert "data" in response_data
    assert isinstance(response_data.get("data"), dict)
    data = response_data.get("data", {})
    assert "userId" in data
    assert "projectId" in data
    assert "sessionId" in data
    assert "name" in data
    assert "repo_url" in data
    assert "filenames" in data
    assert isinstance(data.get("filenames"), list)

def test_tc013_performance_50_sequential_get_requests():
    """TC013: Performance - 50 Sequential GET Requests | Expected: 200"""
    url = f"{BASE_URL}/unittestcases"
    headers = {**COMMON_HEADERS}
    headers["Authorization"] = "Bearer " + AUTH_TOKEN
    params = {
      "userId": "user_abc123",
      "projectId": "proj_xyz456"
    }
    max_response_time_ms = 500
    for i in range(50):
        start_time = time.time()
        response = requests.get(url, headers=headers, params=params, verify=VERIFY_SSL)
        end_time = time.time()
        duration_ms = (end_time - start_time) * 1000
        assert response.status_code == 200, f"Request {i+1}/50: Expected 200, got {response.status_code} | {response.text[:200]}"
        assert duration_ms <= max_response_time_ms, f"Request {i+1}/50: Response time {duration_ms:.2f}ms exceeded max of {max_response_time_ms}ms"

def test_tc014_negative_wrong_data_type_for_userid_integer():
    """TC014: Negative - Wrong Data Type for userId (Integer) | Expected: 404"""
    url = f"{BASE_URL}/unittestcases"
    headers = {**COMMON_HEADERS}
    headers["Authorization"] = "Bearer " + AUTH_TOKEN
    params = {
      "userId": 12345,
      "projectId": "proj_xyz456"
    }
    response = requests.get(url, headers=headers, params=params, verify=VERIFY_SSL)
    assert response.status_code == 404, f"Expected 404, got {response.status_code} | {response.text[:200]}"
    response_data = response.json()
    assert "success" in response_data
    assert "message" in response_data

def test_tc015_negative_special_characters_in_projectid():
    """TC015: Negative - Special Characters in projectId | Expected: 404"""
    url = f"{BASE_URL}/unittestcases"
    headers = {**COMMON_HEADERS}
    headers["Authorization"] = "Bearer " + AUTH_TOKEN
    params = {
      "userId": "user_abc123",
      "projectId": "proj_!@#$%^&*()"
    }
    response = requests.get(url, headers=headers, params=params, verify=VERIFY_SSL)
    assert response.status_code == 404, f"Expected 404, got {response.status_code} | {response.text[:200]}"
    response_data = response.json()
    assert "success" in response_data
    assert "message" in response_data

def test_tc017_undocumented_post_to_save_unit_test_filenames():
    """TC017: Undocumented - POST to Save Unit Test Filenames | Expected: 201"""
    url = f"{BASE_URL}/unittestcases"
    headers = {**COMMON_HEADERS}
    headers["Authorization"] = "Bearer " + AUTH_TOKEN
    headers["Content-Type"] = "application/json"
    payload = {
      "userId": "user_abc123",
      "projectId": "proj_new_project_789",
      "name": "New Feature Tests",
      "repo_url": "https://github.com/acme/new-feature",
      "filenames": [
        "src/feature/componentA.js",
        "src/feature/componentB.js"
      ]
    }
    response = requests.post(url, headers=headers, json=payload, verify=VERIFY_SSL)
    assert response.status_code == 201, f"Expected 201, got {response.status_code} | {response.text[:200]}"
    response_data = response.json()
    assert "success" in response_data
    assert "message" in response_data