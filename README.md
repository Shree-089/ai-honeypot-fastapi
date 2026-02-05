# Agentic Honeypot for Scam Detection

This project implements an AI-powered agentic honeypot that detects scam messages,
autonomously engages scammers, and extracts actionable intelligence such as UPI IDs,
bank account numbers, and phishing URLs.

## Features
- Scam intent detection
- Session-based conversation memory
- Adaptive agent replies based on extracted intelligence
- Structured JSON API using FastAPI

## Tech Stack
- Python
- FastAPI
- Regex-based intelligence extraction

## API Endpoint
POST /honeypot  
Authenticated via `x-api-key` header
