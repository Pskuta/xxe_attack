# XXE Burp Server

Serwer HTTP w Javie do testowania XXE z poziomu Postman. Udostępnia endpoint `POST /parse`, który przekazuje treść XML do podatnego albo bezpiecznego parsera.

## Endpointy

- `GET /health`
- `GET /`
- `POST /parse?mode=vulnerable`
- `POST /parse?mode=secure`

## Uruchomienie

```cmd
cd /d X:\xxe_atack\xxe-burp-server
docker build -t xxe-burp-server .
docker run --rm -it -p 8080:8080 xxe-burp-server
```

