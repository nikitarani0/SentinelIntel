import pytest
from sentinelintel.db import connect
@pytest.fixture
def db(tmp_path):
 c=connect(tmp_path/"test.db"); yield c; c.close()
