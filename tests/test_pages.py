import pytest


@pytest.mark.parametrize("path", ["/", "/login", "/verify-otp", "/dashboard"])
def test_pages_render(client, path):
    response = client.get(path)
    assert response.status_code == 200
    assert "<html" in response.text


def test_register_page_offers_no_staff_roles(client):
    page = client.get("/").text
    assert 'value="doctor"' not in page
    assert 'value="nurse"' not in page
    assert 'value="admin"' not in page
