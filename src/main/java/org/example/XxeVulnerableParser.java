package org.example;

import org.w3c.dom.*;
import javax.xml.parsers.*;
import java.io.*;
import java.nio.file.*;

public class XxeVulnerableParser {

    // PODATNA METODA – brak jakichkolwiek zabezpieczeń parsera XML
    public static String parseXmlVulnerable(String xmlInput) throws Exception {
        DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
        // PODATNOŚĆ: fabryka nie wyłącza DTD (Document Type Definition) ani encji zewnętrznych.

        DocumentBuilder builder = factory.newDocumentBuilder();
        InputStream is = new ByteArrayInputStream(xmlInput.getBytes("UTF-8"));
        Document doc = builder.parse(is);
        doc.getDocumentElement().normalize();

        NodeList nodes = doc.getElementsByTagName("name");
        StringBuilder result = new StringBuilder();
        for (int i = 0; i < nodes.getLength(); i++) {
            result.append("Wartość: ").append(nodes.item(i).getTextContent()).append("\n");
        }
        return result.toString();
    }


    // BEZPIECZNA METODA – encje zewnętrzne wyłączone
    public static String parseXmlSecure(String xmlInput) throws Exception {
        DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();

        // zakaz DOCTYPE (najskuteczniejsza ochrona)
        factory.setFeature(
                "http://apache.org/xml/features/disallow-doctype-decl", true);
        // wyłączenie encji zewnętrznych ogólne
        factory.setFeature(
                "http://xml.org/sax/features/external-general-entities", false);
        // wyłączenie encji zewnętrznych parametrycznie
        factory.setFeature(
                "http://xml.org/sax/features/external-parameter-entities", false);
        // brak ładowania zewnętrznego DTD
        factory.setFeature(
                "http://apache.org/xml/features/nonvalidating/load-external-dtd", false);

        factory.setXIncludeAware(false);
        factory.setExpandEntityReferences(false);

        DocumentBuilder builder = factory.newDocumentBuilder();
        InputStream is = new ByteArrayInputStream(xmlInput.getBytes("UTF-8"));

        try {
            Document doc = builder.parse(is);
            doc.getDocumentElement().normalize();
            NodeList nodes = doc.getElementsByTagName("name");
            StringBuilder result = new StringBuilder();
            for (int i = 0; i < nodes.getLength(); i++) {
                result.append("Wartość: ").append(nodes.item(i).getTextContent()).append("\n");
            }
            return result.toString();
        } catch (Exception e) {
            return "[BEZPIECZNY PARSER] Odrzucono: " + e.getMessage();
        }
    }

    public static void main(String[] args) throws Exception {
        Path payloadsDir = Path.of("payloads");

        String normalXml = Files.readString(payloadsDir.resolve("normal.xml"));
        String xxePasswd = Files.readString(payloadsDir.resolve("xxe_passwd.xml"));
        String xxeSsrf = Files.readString(payloadsDir.resolve("xxe_ssrf.xml"));
        String xxeBillions = Files.readString(payloadsDir.resolve("xxe_billion_laughs.xml"));

        System.out.println("  ========DEMONSTRACJA XXE========");

        System.out.println("\n[1] Normalny XML – PODATNY parser:");
        System.out.println(parseXmlVulnerable(normalXml));

        System.out.println("\n[2] Payload /etc/passwd – PODATNY parser:");
        try {
            System.out.println(parseXmlVulnerable(xxePasswd));
        } catch (Exception e) {
            System.out.println("Błąd parsera: " + e.getMessage());
        }

        System.out.println("\n[3] Payload SSRF – PODATNY parser:");
        try {
            System.out.println(parseXmlVulnerable(xxeSsrf));
        } catch (Exception e) {
            System.out.println("Błąd parsera: " + e.getMessage());
        }

        // Billion Laughs przez PODATNY parser = pewny crash
        // Dlatego test odbywa się tylko przez bezpieczny parser
        System.out.println("\n[4] Billion Laughs – PODATNY parser (celowo pominięty):");
        System.out.println("    >> Pominięto.\n");

        System.out.println("-".repeat(60));

        System.out.println("\n[5] Normalny XML – BEZPIECZNY parser:");
        System.out.println(parseXmlSecure(normalXml));

        System.out.println("\n[6] Payload /etc/passwd – BEZPIECZNY parser:");
        System.out.println(parseXmlSecure(xxePasswd));

        System.out.println("\n[7] Payload SSRF – BEZPIECZNY parser:");
        System.out.println(parseXmlSecure(xxeSsrf));

        System.out.println("\n[8] Billion Laughs – BEZPIECZNY parser:");
        System.out.println(parseXmlSecure(xxeBillions));
    }}