import Foundation
import Combine

final class ScanResult: Identifiable, ObservableObject, Codable {
    let id: UUID
    let ip: String
    let isAlive: Bool
    let method: String
    let responseTime: TimeInterval
    @Published var macAddress: String?
    @Published var vendor: String?
    @Published var hostname: String?
    @Published var openPorts: [Int] = []
    @Published var isPortScanning: Bool = false

    enum CodingKeys: String, CodingKey {
        case id, ip, isAlive, method, responseTime, macAddress, vendor, hostname, openPorts, isPortScanning
    }

    init(
        id: UUID = UUID(),
        ip: String,
        isAlive: Bool,
        method: String,
        responseTime: TimeInterval,
        macAddress: String?,
        vendor: String? = nil,
        hostname: String? = nil,
        openPorts: [Int] = [],
        isPortScanning: Bool = false
    ) {
        self.id = id
        self.ip = ip
        self.isAlive = isAlive
        self.method = method
        self.responseTime = responseTime
        self.macAddress = macAddress
        self.vendor = vendor
        self.hostname = hostname
        self.openPorts = openPorts
        self.isPortScanning = isPortScanning
    }

    required init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        if let idString = try container.decodeIfPresent(String.self, forKey: .id),
           let decoded = UUID(uuidString: idString) {
            id = decoded
        } else {
            id = UUID()
        }
        ip = try container.decode(String.self, forKey: .ip)
        isAlive = try container.decode(Bool.self, forKey: .isAlive)
        method = try container.decode(String.self, forKey: .method)
        responseTime = try container.decode(TimeInterval.self, forKey: .responseTime)
        macAddress = try container.decodeIfPresent(String.self, forKey: .macAddress)
        openPorts = try container.decodeIfPresent([Int].self, forKey: .openPorts) ?? []
        isPortScanning = try container.decodeIfPresent(Bool.self, forKey: .isPortScanning) ?? false
        vendor = try container.decodeIfPresent(String.self, forKey: .vendor)
        hostname = try container.decodeIfPresent(String.self, forKey: .hostname)
    }

    func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(id.uuidString, forKey: .id)
        try container.encode(ip, forKey: .ip)
        try container.encode(isAlive, forKey: .isAlive)
        try container.encode(method, forKey: .method)
        try container.encode(responseTime, forKey: .responseTime)
        try container.encodeIfPresent(macAddress, forKey: .macAddress)
        try container.encodeIfPresent(vendor, forKey: .vendor)
        try container.encodeIfPresent(hostname, forKey: .hostname)
        try container.encode(openPorts, forKey: .openPorts)
        try container.encode(isPortScanning, forKey: .isPortScanning)
    }
}
