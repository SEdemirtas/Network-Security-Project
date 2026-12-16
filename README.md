
# Secure Client-Server Communication

An educational network security project demonstrating certificate-based authentication, cryptographic key exchange and encrypted communication between two clients using Python.

## Project Background

This project was collaboratively developed as part of an undergraduate Network Security course.

## Key Features

- Custom Certificate Authority (CA)
- RSA-2048 key generation
- RSA-PSS digital signatures
- SHA-256 hashing
- Cryptographic key exchange
- Encrypted client communication
- TCP socket programming
- Graphical user interface with Tkinter
- Certificate issuance and communication logs

## System Architecture

```mermaid
flowchart TD
    CA[Certificate Authority]
    C1[Client 1]
    C2[Client 2]
    C1 <-->|Certificate Request and Issuance| CA
    C2 <-->|Certificate Request and Issuance| CA
    C1 <-->|Key Exchange and Encrypted Messages| C2
```

## Technologies

| Technology | Purpose |
|---|---|
| Python | Application development |
| RSA-2048 | Asymmetric cryptography |
| RSA-PSS | Digital signatures |
| SHA-256 | Cryptographic hashing |
| Cryptography | Cryptographic operations |
| TCP Sockets | Network communication |
| Tkinter | Graphical user interface |
| Threading | Concurrent operations |
| JSON | Message serialization |

## Repository Structure

```text
secure-client-server-communication/
├── ca_server.py
├── unfied_client.py
├── requirements.txt
├── .gitignore
└── README.md
```

## Installation

Install Python and the required dependencies:

```bash
python -m pip install -r requirements.txt
```

Tkinter must also be available in your Python environment.

## Usage

### 1. Start the Certificate Authority

```bash
python ca_server.py
```

Click **Start CA Server**.

### 2. Start Client 2

```bash
python unfied_client.py
```

Select Client 2, request a certificate and start the listener.

### 3. Start Client 1

Open another terminal:

```bash
python unfied_client.py
```

Select Client 1, request a certificate and initiate the connection and key exchange.

### 4. Exchange Messages

Use the graphical interface to exchange encrypted messages and inspect communication logs.

## Security Scope and Limitations

This project is an educational prototype intended to demonstrate fundamental network security and cryptographic concepts.

It uses a custom certificate format and communication protocol rather than a standardized production PKI or TLS implementation.

The implementation has not undergone a formal security audit and should not be used to protect sensitive production data.

## Contributors

- Ömer Demirtaş
- Project collaborator

Developed collaboratively for educational purposes.

## Contact

[LinkedIn](https://www.linkedin.com/in/ömer-demirtaş/) | [GitHub](https://github.com/SEdemirtas)
