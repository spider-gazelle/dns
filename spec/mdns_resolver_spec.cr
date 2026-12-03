require "./spec_helper"
require "./support/dns_stub"

describe DNS::Resolver::MDNS do
  it "routes an expanded .local candidate to mDNS when unicast has no answer" do
    queries = [] of {Symbol, String}
    unicast = DNSStub.new
    unicast.serve_udp do |query, _, _|
      queries << {:unicast, query.questions.first.name}
      dns_response(query, response_code: 3_u8)
    end
    multicast = DNSStub.new
    multicast.serve_udp do |query, _, _|
      name = query.questions.first.name
      queries << {:mdns, name}
      dns_response(query, answers: [a_answer(name)])
    end
    resolver = udp_resolver(unicast)
    resolver.server_config.search = ["office.local"]
    DNS.default_resolver = resolver

    pattern = DNS.resolvers.keys.find!(&.matches?("printer.office.local"))
    original = DNS.resolvers[pattern]
    DNS.resolvers[pattern] = DNS::Resolver::MDNS.new(["127.0.0.1"], multicast.port.to_u16)

    DNS.query("printer", [DNS::RecordType::A]).map(&.name).should eq ["printer.office.local"]
    queries.should eq [
      {:unicast, "printer.office.local"},
      {:unicast, "printer"},
      {:mdns, "printer.office.local"},
    ]
  ensure
    DNS.resolvers[pattern] = original if pattern && original
    unicast.try(&.close)
    multicast.try(&.close)
  end

  it "propagates errors from the caller when mDNS finds an answer after unicast refuses" do
    unicast = DNSStub.new
    unicast.serve_udp { |query, _, _| dns_response(query, response_code: 5_u8) }
    multicast = DNSStub.new
    multicast.serve_udp do |query, _, _|
      dns_response(query, answers: [a_answer(query.questions.first.name)])
    end
    resolver = udp_resolver(unicast)
    resolver.server_config.search = ["office.local"]
    DNS.default_resolver = resolver

    pattern = DNS.resolvers.keys.find!(&.matches?("printer.office.local"))
    original = DNS.resolvers[pattern]
    DNS.resolvers[pattern] = DNS::Resolver::MDNS.new(["127.0.0.1"], multicast.port.to_u16)

    expect_raises(IO::Error, "caller failed to consume the answer") do
      DNS.query("printer", [DNS::RecordType::A]) do |answer|
        answer.name.should eq "printer.office.local"
        raise IO::Error.new("caller failed to consume the answer")
      end
    end
    unicast.request_count.should eq 2
    multicast.request_count.should eq 1
  ensure
    DNS.resolvers[pattern] = original if pattern && original
    unicast.try(&.close)
    multicast.try(&.close)
  end

  describe "Kubernetes-style cluster.local search domains" do
    k8s_search = ["placeos.svc.cluster.local", "svc.cluster.local", "cluster.local"]

    it "resolves a short service name via unicast without touching mDNS" do
      unicast = DNSStub.new
      unicast.serve_udp do |query, _, _|
        name = query.questions.first.name
        if name == "postgres-cluster-rw.placeos.svc.cluster.local"
          dns_response(query, answers: [a_answer(name, {10_u8, 0_u8, 0_u8, 5_u8})])
        else
          dns_response(query, response_code: 3_u8)
        end
      end
      multicast = DNSStub.new
      multicast.serve_udp { |_, _, _| nil } # nobody answers mDNS in a pod

      resolver = udp_resolver(unicast)
      resolver.server_config.search = k8s_search
      resolver.server_config.ndots = 5
      DNS.default_resolver = resolver
      pattern = DNS.resolvers.keys.find!(&.matches?("x.cluster.local"))
      original = DNS.resolvers[pattern]
      DNS.resolvers[pattern] = DNS::Resolver::MDNS.new(["127.0.0.1"], multicast.port.to_u16)

      DNS.query("postgres-cluster-rw", [DNS::RecordType::A]).map(&.ip_address.address).should eq ["10.0.0.5"]
      unicast.request_count.should eq 1
      multicast.request_count.should eq 0
    ensure
      DNS.resolvers[pattern] = original if pattern && original
      unicast.try(&.close)
      multicast.try(&.close)
    end

    it "resolves a namespace-qualified name found on a later search suffix" do
      queries = [] of String
      unicast = DNSStub.new
      unicast.serve_udp do |query, _, _|
        name = query.questions.first.name
        queries << name
        if name == "redis-headless.reporting.svc.cluster.local"
          dns_response(query, answers: [a_answer(name, {10_u8, 0_u8, 0_u8, 6_u8})])
        else
          dns_response(query, response_code: 3_u8)
        end
      end
      multicast = DNSStub.new
      multicast.serve_udp { |_, _, _| nil }

      resolver = udp_resolver(unicast)
      resolver.server_config.search = k8s_search
      resolver.server_config.ndots = 5
      DNS.default_resolver = resolver
      pattern = DNS.resolvers.keys.find!(&.matches?("x.cluster.local"))
      original = DNS.resolvers[pattern]
      DNS.resolvers[pattern] = DNS::Resolver::MDNS.new(["127.0.0.1"], multicast.port.to_u16)

      DNS.query("redis-headless.reporting", [DNS::RecordType::A]).map(&.ip_address.address).should eq ["10.0.0.6"]
      queries.should eq ["redis-headless.reporting.placeos.svc.cluster.local", "redis-headless.reporting.svc.cluster.local"]
      multicast.request_count.should eq 0
    ensure
      DNS.resolvers[pattern] = original if pattern && original
      unicast.try(&.close)
      multicast.try(&.close)
    end

    it "reports the unicast NXDOMAIN when mDNS also has no answer" do
      queries = [] of {Symbol, String}
      unicast = DNSStub.new
      unicast.serve_udp do |query, _, _|
        queries << {:unicast, query.questions.first.name}
        dns_response(query, response_code: 3_u8)
      end
      multicast = DNSStub.new
      multicast.serve_udp do |query, _, _|
        queries << {:mdns, query.questions.first.name}
        nil
      end

      resolver = udp_resolver(unicast)
      resolver.server_config.search = k8s_search
      resolver.server_config.ndots = 5
      DNS.default_resolver = resolver
      pattern = DNS.resolvers.keys.find!(&.matches?("x.cluster.local"))
      original = DNS.resolvers[pattern]
      mdns = DNS::Resolver::MDNS.new(["127.0.0.1"], multicast.port.to_u16)
      mdns.server_config = DNS::Servers.new([] of String, timeout: 100.milliseconds, attempts: 1)
      DNS.resolvers[pattern] = mdns

      expect_raises(DNS::Packet::NameError, "Hostname lookup for missing-service.placeos.svc.cluster.local failed") do
        DNS.query("missing-service", [DNS::RecordType::A])
      end
      queries.should eq [
        {:unicast, "missing-service.placeos.svc.cluster.local"},
        {:unicast, "missing-service.svc.cluster.local"},
        {:unicast, "missing-service.cluster.local"},
        {:unicast, "missing-service"},
        {:mdns, "missing-service.placeos.svc.cluster.local"},
        {:mdns, "missing-service.svc.cluster.local"},
        {:mdns, "missing-service.cluster.local"},
      ]
    ensure
      DNS.resolvers[pattern] = original if pattern && original
      unicast.try(&.close)
      multicast.try(&.close)
    end
  end

  {% if flag?(:linux) %}
    it "sends to the mDNS multicast group over the configured interface" do
      group = "224.0.0.251"
      stub = DNSStub.new("0.0.0.0", multicast_group: group)
      stub.serve_udp do |query, _, _|
        dns_response(query, answers: [a_answer(query.questions.first.name)])
      end
      resolver = DNS::Resolver::MDNS.new([group], stub.port.to_u16, ipv4_interface: "127.0.0.1")
      answers = [] of DNS::Packet::ResourceRecord
      resolver.query("printer.local", group, {1_u16 => 1_u16}, 1.second) do |packet|
        answers.concat(packet.answers)
      end
      answers.map(&.name).should eq ["printer.local"]
      stub.request_count.should eq 1
    ensure
      stub.try(&.close)
    end
  {% end %}

  it "resolves an absolute .local name when one reply contains A and AAAA" do
    stub = DNSStub.new
    stub.serve_udp do |query, count, _|
      if count == 2
        name = query.questions.first.name
        dns_response(query, answers: [a_answer(name), aaaa_answer(name)])
      end
    end

    name = "printer.local."
    pattern = DNS.resolvers.keys.find!(&.matches?(name.rchop('.')))
    original = DNS.resolvers[pattern]
    resolver = DNS::Resolver::MDNS.new(["127.0.0.1"], stub.port.to_u16)
    DNS.resolvers[pattern] = resolver

    DNS.select_resolver(name).should be(resolver)
    DNS.query(name, [DNS::RecordType::A, DNS::RecordType::AAAA])
      .map(&.ip_address.address).sort!.should eq ["2001:db8::1", "93.184.216.34"]
    stub.request_count.should eq 2
  ensure
    DNS.resolvers[pattern] = original if pattern && original
    stub.try(&.close)
  end

  it "waits for each requested type when a reply is duplicated" do
    stub = DNSStub.new
    stub.serve_udp do |query, _, source|
      name = query.questions.first.name
      answer = query.questions.first.type == 1 ? a_answer(name) : aaaa_answer(name)
      packet = dns_response(query, answers: [answer])
      stub.reply(packet, source) if answer.type == 1
      packet
    end

    resolver = DNS::Resolver::MDNS.new(["127.0.0.1"], stub.port.to_u16)
    types = [] of UInt16
    resolver.query("printer.local", "127.0.0.1", {1_u16 => 1_u16, 2_u16 => 28_u16}, 1.second) do |reply|
      types.concat(reply.answers.map(&.type))
    end
    types.sort.should eq [1_u16, 28_u16]
  ensure
    stub.try(&.close)
  end

  it "returns a single address family after the response window closes" do
    stub = DNSStub.new
    stub.serve_udp do |query, _, _|
      dns_response(query, answers: [a_answer("printer.local")]) if query.questions.first.type == 1
    end
    resolver = DNS::Resolver::MDNS.new(["127.0.0.1"], stub.port.to_u16)
    types = [] of UInt16
    resolver.query("printer.local", "127.0.0.1", {1_u16 => 1_u16, 2_u16 => 28_u16}, 250.milliseconds) do |reply|
      types.concat(reply.answers.map(&.type))
    end
    types.should eq [1_u16]
  ensure
    stub.try(&.close)
  end
end
