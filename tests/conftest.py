import pytest
from app import create_app, db


@pytest.fixture
def app(tmp_path):
    app = create_app({"TESTING": True, "WTF_CSRF_ENABLED": False, "SQLALCHEMY_DATABASE_URI": f"sqlite:///{tmp_path / 'test.db'}", "SECRET_KEY": "test-secret"})
    with app.app_context():
        db.drop_all()
        db.create_all()
        from app.models import User
        user = User(username="analyst", role="SOC Analyst")
        user.set_password("long-test-password")
        db.session.add(user)
        db.session.commit()
    yield app
    with app.app_context():
        db.session.remove()
        db.drop_all()


@pytest.fixture
def client(app): return app.test_client()


@pytest.fixture
def login(client):
    client.post("/login", data={"username": "analyst", "password": "long-test-password"})
    return client
