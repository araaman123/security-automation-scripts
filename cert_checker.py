import ssl
import socket
import datetime
from urllib.parse import urlparse

def check_certificate(hostname, port=443):
    
  
    'Check SSL/TLS certificate details for a given hostname.'
    
  
    
    try:
        # Create SSL context
        context = ssl.create_default_context()
        
        # Create socket connection
        with socket.create_connection((hostname, port)) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                
                # Extract certificate details
                not_after = datetime.datetime.strptime(cert['notAfter'], '%b %d %H:%M:%S %Y %Z')
                issuer = dict(x[0] for x in cert['issuer'])
                
                return {
                    'hostname': hostname,
                    'expires': not_after,
                    'issuer': issuer.get('organizationName', 'Unknown'),
                    'days_remaining': (not_after - datetime.datetime.now()).days
                }
    
    except Exception as e:
        return {
            'hostname': hostname,
            'error': str(e)
        }

def main():
    # Example usage
    websites = [
        'www.google.com',
        'www.github.com',
        'www.python.org'
    ]
    
    for site in websites:
        result = check_certificate(site)
        
        if 'error' in result:
            print(f"Error checking {result['hostname']}: {result['error']}")
        else:
            print(f"\nCertificate details for {result['hostname']}:")
            print(f"Expires: {result['expires']}")
            print(f"Issuer: {result['issuer']}")
            print(f"Days remaining: {result['days_remaining']}")

if __name__ == "__main__":
    main()