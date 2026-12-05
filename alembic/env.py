import os

from alembic import context
from sqlalchemy import create_engine

from cal_models import Base


def includes(name, kind, parent):
    return kind != "table" or name in Base.metadata.tables


engine = create_engine(os.environ["CAL_RUN_DATABASE_URL"], hide_parameters=True)
try:
    with engine.connect() as connection:
        context.configure(connection=connection, target_metadata=Base.metadata, include_name=includes, compare_server_default=True)
        with context.begin_transaction():
            context.run_migrations()
finally:
    engine.dispose()
