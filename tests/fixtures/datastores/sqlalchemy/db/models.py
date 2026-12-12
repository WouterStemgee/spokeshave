from sqlalchemy import Column, Integer, MetaData, Table
from sqlalchemy.orm import DeclarativeBase


class Base(DeclarativeBase):
    pass


class Account(Base):
    __tablename__ = "accounts"
    __table_args__ = {"schema": "bank"}
    id = Column(Integer, primary_key=True)


metadata = MetaData()
ledger = Table("ledger", metadata, Column("id", Integer), schema="bank")
