package in.sounodip.security_log_analyzer.core;

import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.NodeList;

import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilderFactory;
import java.io.ByteArrayInputStream;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.time.Instant;
import java.util.*;

public final class WindowsSecurityParser {
    private static final String PROVIDER= "Microsoft-Windows-Security-Auditing";
    private static final Set<String> CREDENTIAL_STATUSES = Set.of("0xc000006a", "0xc0000064");

    public LinuxAuthParser.ParseResult parse(byte[] xmlBytes) {
        Document doc = parseXmlSecurely(xmlBytes);
        NodeList eventNodes = doc.getElementsByTagNameNS("*", "Event");

        var events = new ArrayList<SecurityEvent>();
        var malformed = new ArrayList<Integer>();
        int ignored = 0;

        for (int i = 0; i < eventNodes.getLength(); i++) {
            int position = i + 1;
            Element eventEl = (Element) eventNodes.item(i);

            try {
                Element system = firstChild(eventEl, "System");
                if (system == null) {
                    malformed.add(position);
                    continue;
                }

                Element providerEl = firstChild(system, "Provider");
                String providerName = providerEl != null ? providerEl.getAttribute("Name") : "";
                if (!PROVIDER.equals(providerName)) {
                    ignored++;
                    continue;
                }

                String eventIdText = textOf(system, "EventID");
                if (eventIdText == null) {
                    malformed.add(position);
                    continue;
                }
                int eventId = Integer.parseInt(eventIdText.trim());
                if (eventId != 4625 && eventId != 4624 && eventId != 4720) {
                    ignored++;
                    continue;
                }

                Element timeCreated = firstChild(system, "TimeCreated");
                String sysTime = timeCreated != null ? timeCreated.getAttribute("SystemTime") : null;
                String computer = textOf(system, "Computer");
                if (sysTime == null || sysTime.isBlank() || computer == null || computer.isBlank()) {
                    malformed.add(position);
                    continue;
                }

                Instant occurredAt = Instant.parse(sysTime.trim());
                String host = computer.trim().toLowerCase(Locale.ROOT);
                String recordId = textOf(system, "EventRecordID");

                Map<String, String> data = readEventData(eventEl);
                String targetAccount = normalizeAccount(data.get("TargetDomainName"), data.get("TargetUserName"));
                if (targetAccount == null) {
                    malformed.add(position);
                    continue;
                }

                String sourceIp = normalizeOptionalIp(data.get("IpAddress"));
                Integer logonType = parseOptionalInt(data.get("LogonType"));
                SecurityEvent.Service service = mapService(logonType);

                if (eventId == 4625) {
                    String status = lower(data.get("Status"));
                    String subStatus = lower(data.get("SubStatus"));
                    boolean credSignal = CREDENTIAL_STATUSES.contains(status)
                            || CREDENTIAL_STATUSES.contains(subStatus);
                    events.add(new SecurityEvent(
                            position, occurredAt, host, sourceIp, targetAccount, null,
                            service, SecurityEvent.Kind.AUTH_FAILURE, credSignal,
                            eventId, recordId, logonType));
                } else if (eventId == 4624) {
                    events.add(new SecurityEvent(
                            position, occurredAt, host, sourceIp, targetAccount, null,
                            service, SecurityEvent.Kind.AUTH_SUCCESS, true,
                            eventId, recordId, logonType));
                } else {
                    String actor = normalizeAccount(data.get("SubjectDomainName"), data.get("SubjectUserName"));
                    events.add(new SecurityEvent(
                            position, occurredAt, host, sourceIp, targetAccount, actor,
                            SecurityEvent.Service.WINDOWS_OTHER, SecurityEvent.Kind.ACCOUNT_CREATED, false,
                            eventId, recordId, logonType));
                }
            } catch (Exception ex) {
                malformed.add(position);
            }
        }

        return new LinuxAuthParser.ParseResult(List.copyOf(events), ignored, List.copyOf(malformed));
    }

    private static Document parseXmlSecurely(byte[] xmlBytes) {
        try {
            var factory = DocumentBuilderFactory.newInstance();
            factory.setNamespaceAware(true);
            factory.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
            factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
            factory.setFeature("http://xml.org/sax/features/external-general-entities", false);
            factory.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
            factory.setXIncludeAware(false);
            factory.setExpandEntityReferences(false);
            return factory.newDocumentBuilder().parse(new ByteArrayInputStream(xmlBytes));
        } catch (Exception ex) {
            throw new IllegalArgumentException("Invalid or unsafe Windows XML document: " + ex.getMessage(), ex);
        }
    }

    private static Map<String, String> readEventData(Element eventEl) {
        Map<String, String> map = new HashMap<>();
        Element eventData = firstChild(eventEl, "EventData");
        if (eventData == null) return map;
        NodeList nodes = eventData.getElementsByTagNameNS("*", "Data");
        for (int i = 0; i < nodes.getLength(); i++) {
            Element dataEl = (Element) nodes.item(i);
            String name = dataEl.getAttribute("Name");
            if (name != null && !name.isBlank()) {
                map.put(name, dataEl.getTextContent() != null ? dataEl.getTextContent().trim() : "");
            }
        }
        return map;
    }

    private static Element firstChild(Element parent, String localName){
        NodeList nodes = parent.getElementsByTagNameNS("*", localName);
        return nodes.getLength() > 0? (Element) nodes.item(0) : null;
    }

    private static String textOf(Element parent, String localName){
        Element el = firstChild(parent, localName);
        return el != null && el.getTextContent() != null ? el.getTextContent().trim() : null;
    }

    private static String normalizeAccount(String domain, String user){
        if(user == null || user.isBlank() || user.equals("-")) return null;
        String u = user.trim().toLowerCase(Locale.ROOT);
        if( domain == null || domain.isBlank() || domain.equals("-")) return u;
        return domain.trim().toLowerCase(Locale.ROOT) + "\\" + u;
    }

    private static String normalizeOptionalIp(String ip) throws UnknownHostException {
        if (ip == null || ip.isBlank() || ip.equals("-") || ip.equals("::1") || ip.equals("127.0.0.1")) {
            return null;
        }
        return InetAddress.getByName(ip.trim()).getHostAddress();
    }

    private static Integer parseOptionalInt(String val){
        if (val == null || val.isBlank() || val.equals("-")) return null;
        return Integer.parseInt(val.trim());
    }

    private static SecurityEvent.Service mapService(Integer logonType){
        if (logonType == null) return SecurityEvent.Service.WINDOWS_OTHER;
        return switch(logonType){
            case 3 -> SecurityEvent.Service.WINDOWS_NETWORK;
            case 10 -> SecurityEvent.Service.WINDOWS_REMOTE_INTERACTIVE;
            default -> SecurityEvent.Service.WINDOWS_OTHER;
        };
    }

    private static String lower(String s){
        return s == null? "" : s.trim().toLowerCase(Locale.ROOT);
    }
}
