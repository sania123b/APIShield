
from locust import HttpUser, task, between

class APIShieldUser(HttpUser):

    wait_time = between(0.1, 0.3)

    @task
    def test_api(self):
        self.client.get("/", name="API Home")
