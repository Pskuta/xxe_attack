package org.example;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import org.w3c.dom.Document;
import org.w3c.dom.NodeList;

import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;

public class XxeBurpServer {

    public static String parseXmlVulnerable(String xmlInput) throws Exception {
        DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
        DocumentBuilder builder = factory.newDocumentBuilder();
        InputStream is = new ByteArrayInputStream(xmlInput.getBytes(StandardCharsets.UTF_8));
        Document doc = builder.parse(is);
        doc.getDocumentElement().normalize();

        NodeList nodes = doc.getElementsByTagName("name");
        StringBuilder result = new StringBuilder();
        for (int i = 0; i < nodes.getLength(); i++) {
            result.append("Wartość: ").append(nodes.item(i).getTextContent()).append("\n");
        }
        if (result.length() == 0) result.append("Brak elementów <name>.\n");
        return result.toString();
    }

    public static String parseXmlSecure(String xmlInput) throws Exception {
        DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
        factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        factory.setFeature("http://xml.org/sax/features/external-general-entities", false);
        factory.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
        factory.setFeature("http://apache.org/xml/features/nonvalidating/load-external-dtd", false);
        factory.setXIncludeAware(false);
        factory.setExpandEntityReferences(false);

        DocumentBuilder builder = factory.newDocumentBuilder();
        InputStream is = new ByteArrayInputStream(xmlInput.getBytes(StandardCharsets.UTF_8));

        try {
            Document doc = builder.parse(is);
            doc.getDocumentElement().normalize();
            NodeList nodes = doc.getElementsByTagName("name");
            StringBuilder result = new StringBuilder();
            for (int i = 0; i < nodes.getLength(); i++) {
                result.append("Wartość: ").append(nodes.item(i).getTextContent()).append("\n");
            }
            if (result.length() == 0) result.append("Brak elementów <name>.\n");
            return result.toString();
        } catch (Exception e) {
            return "[BEZPIECZNY PARSER] Odrzucono: " + e.getMessage();
        }
    }

    public static void main(String[] args) throws Exception {
        HttpServer server = HttpServer.create(new InetSocketAddress("0.0.0.0", 8080), 0);

        server.createContext("/", ex -> send(ex, 200, "text/plain; charset=utf-8", root()));

        server.createContext("/health", ex -> {
            if (!"GET".equalsIgnoreCase(ex.getRequestMethod())) {
                send(ex, 405, "text/plain; charset=utf-8", "Method Not Allowed");
                return;
            }
            send(ex, 200, "text/plain; charset=utf-8", "OK");
        });

        server.createContext("/parse", ex -> {
            try {
                if (!"POST".equalsIgnoreCase(ex.getRequestMethod())) {
                    send(ex, 405, "text/plain; charset=utf-8", "Użyj POST");
                    return;
                }

                String ct = ex.getRequestHeaders().getFirst("Content-Type");
                if (ct == null || !ct.toLowerCase().contains("xml")) {
                    send(ex, 415, "text/plain; charset=utf-8", "Wymagany Content-Type: application/xml");
                    return;
                }

                String mode = query(ex.getRequestURI().getRawQuery(), "mode");
                if (mode == null) mode = "vulnerable";

                String body = new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
                String out = "secure".equalsIgnoreCase(mode) ? parseXmlSecure(body) : parseXmlVulnerable(body);
                send(ex, 200, "text/plain; charset=utf-8", out);
            } catch (Exception e) {
                send(ex, 500, "text/plain; charset=utf-8", "[BŁĄD] " + e.getMessage());
            }
        });

        server.setExecutor(null);
        server.start();
        System.out.println("XXE Burp server started on http://0.0.0.0:8080");
    }

    private static String root() {
        return "XXE Burp Server\n\n" +
                "GET  /health\n" +
                "POST /parse?mode=vulnerable\n" +
                "POST /parse?mode=secure\n\n" +
                "Content-Type: application/xml\n";
    }

    private static String query(String q, String key) {
        if (q == null || q.isEmpty()) return null;
        for (String part : q.split("&")) {
            String[] kv = part.split("=", 2);
            if (kv.length == 2 && kv[0].equals(key)) return kv[1];
        }
        return null;
    }

    private static void send(HttpExchange ex, int code, String ct, String body) throws IOException {
        byte[] b = body.getBytes(StandardCharsets.UTF_8);
        ex.getResponseHeaders().set("Content-Type", ct);
        ex.sendResponseHeaders(code, b.length);
        try (OutputStream os = ex.getResponseBody()) {
            os.write(b);
        }
    }
}