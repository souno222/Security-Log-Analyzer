package in.sounodip.security_log_analyzer.core;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.time.DateTimeException;
import java.time.LocalDate;
import java.time.LocalTime;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.time.temporal.ChronoField;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.regex.Pattern;

public final class LinuxAuthParser {

    private static final String SSHD = "sshd(?:\\[\\d+\\])?:\\h+";
    private static final String ACTION =
            "Failed password|Accepted password|Accepted publickey";

    private static final Pattern LOGIN_MESSAGE =
            Pattern.compile("\\b" + SSHD + "(?:" + ACTION + ")\\b");

    private static final Pattern LOG_LINE = Pattern.compile(
            "^(?<month>[A-Za-z]{3})\\h+(?<day>\\d{1,2})\\h+"
                    + "(?<time>\\d{2}:\\d{2}:\\d{2})\\h+(?<host>\\S+)\\h+"
                    + SSHD + "(?<action>" + ACTION + ") for (?:invalid user )?"
                    + "(?<user>\\S+) from (?<ip>\\S+) port \\d+(?:\\h+.*)?$");

    private static final DateTimeFormatter MONTH =
            DateTimeFormatter.ofPattern("MMM", Locale.ENGLISH);

    public ParseResult parse(String content, int year, ZoneId zone) {
        var events = new ArrayList<SecurityEvent>();
        var malformed = new ArrayList<Integer>();
        int ignored = 0;
        List<String> lines = content.lines().toList();

        for (int index = 0; index < lines.size(); index++) {
            int lineNumber = index + 1;
            String line = lines.get(index);
            var match = LOG_LINE.matcher(line);

            if (!match.matches()) {
                if (LOGIN_MESSAGE.matcher(line).find()) {
                    malformed.add(lineNumber);
                } else {
                    ignored++;
                }
                continue;
            }

            try {
                int month = MONTH.parse(match.group("month"))
                        .get(ChronoField.MONTH_OF_YEAR);
                int day = Integer.parseInt(match.group("day"));
                var localTime = LocalDate.of(year, month, day)
                        .atTime(LocalTime.parse(match.group("time")));

                var offsets = zone.getRules().getValidOffsets(localTime);
                if (offsets.size() != 1) {
                    malformed.add(lineNumber);
                    continue;
                }

                String action = match.group("action");
                var kind = action.equals("Failed password")
                        ? SecurityEvent.Kind.AUTH_FAILURE
                        : SecurityEvent.Kind.AUTH_SUCCESS;
                boolean credentialSignal = action.equals("Failed password")
                        || action.equals("Accepted password");

                events.add(new SecurityEvent(
                        lineNumber,
                        localTime.toInstant(offsets.getFirst()),
                        match.group("host").toLowerCase(Locale.ROOT),
                        normalizeIp(match.group("ip")),
                        match.group("user"),
                        null,
                        SecurityEvent.Service.SSH,
                        kind,
                        credentialSignal,
                        null,
                        null,
                        null));
            } catch (DateTimeException | UnknownHostException ex) {
                malformed.add(lineNumber);
            }
        }

        return new ParseResult(List.copyOf(events), ignored, List.copyOf(malformed));
    }

    private static String normalizeIp(String address) throws UnknownHostException {
        if (address.contains(":") && address.matches("[0-9a-fA-F:.]+")) {
            return InetAddress.getByName(address).getHostAddress();
        }

        if (!address.matches("(?:[0-9]{1,3}\\.){3}[0-9]{1,3}")) {
            throw new UnknownHostException(address);
        }

        String[] octets = address.split("\\.");
        for (int index = 0; index < octets.length; index++) {
            int octet = Integer.parseInt(octets[index]);
            if (octet > 255) {
                throw new UnknownHostException(address);
            }
            octets[index] = Integer.toString(octet);
        }
        return String.join(".", octets);
    }

    public record ParseResult(
            List<SecurityEvent> events,
            int ignoredCount,
            List<Integer> malformedLines
    ) {}
}