require "./spec_helper"
require "./support/dns_stub"

describe "DNS search" do
  it "uses the first route matching the original name for the entire primary search" do
    primary = DNSStub.new
    alternate = DNSStub.new
    queries = [] of String
    primary.serve_udp do |query, _, _|
      name = query.questions.first.name
      queries << name
      if name == "routed-host.second.test"
        dns_response(query, answers: [a_answer(name)])
      else
        dns_response(query, response_code: 3_u8)
      end
    end
    alternate.serve_udp do |query, _, _|
      dns_response(query, answers: [a_answer(query.questions.first.name, {192_u8, 0_u8, 2_u8, 2_u8})])
    end
    resolver = udp_resolver(primary)
    resolver.server_config.search = ["first.test", "second.test"]
    alternate_resolver = udp_resolver(alternate)
    DNS.default_resolver = alternate_resolver
    original_route = /\Arouted-host\z/
    later_route = /\Arouted-host\z/i
    expanded_route = /\.first\.test\z/
    DNS.resolvers[original_route] = resolver
    DNS.resolvers[later_route] = alternate_resolver
    DNS.resolvers[expanded_route] = alternate_resolver

    DNS.query("routed-host", [DNS::RecordType::A]).map(&.name).should eq ["routed-host.second.test"]
    queries.should eq ["routed-host.first.test", "routed-host.second.test"]
    alternate.request_count.should eq 0
  ensure
    DNS.resolvers.delete(original_route) if original_route
    DNS.resolvers.delete(later_route) if later_route
    DNS.resolvers.delete(expanded_route) if expanded_route
    primary.try(&.close)
    alternate.try(&.close)
  end

  it "continues trying primary candidates after a refusal and a timeout" do
    stub = DNSStub.new
    queries = [] of String
    stub.serve_udp do |query, _, _|
      name = query.questions.first.name
      queries << name unless queries.last? == name # ignore retransmissions of one candidate
      case name
      when "search-host.refused.test"   then dns_response(query, response_code: 5_u8)
      when "search-host.no-answer.test" then nil
      else                                   dns_response(query, answers: [a_answer(name)])
      end
    end
    resolver = udp_resolver(stub, timeout: 1.second)
    resolver.server_config.search = ["refused.test", "no-answer.test", "working.test"]
    DNS.default_resolver = resolver

    DNS.query("search-host", [DNS::RecordType::A]).map(&.name).should eq ["search-host.working.test"]
    queries.should eq ["search-host.refused.test", "search-host.no-answer.test", "search-host.working.test"]
  ensure
    stub.try(&.close)
  end

  it "uses a primary address when another address family times out" do
    primary = DNSStub.new
    alternate = DNSStub.new
    queries = [] of String
    primary.serve_udp do |query, _, _|
      question = query.questions.first
      queries << question.name
      if question.name != "search-host.first.test"
        dns_response(query, response_code: 3_u8)
      elsif question.type == DNS::RecordType::A.value
        dns_response(query, answers: [a_answer(question.name)])
      end
    end
    alternate.serve_udp { |query, _, _| dns_response(query) }
    resolver = udp_resolver(primary, timeout: 1.second)
    resolver.server_config.search = ["first.test", "second.test"]
    DNS.default_resolver = resolver
    route = /\.first\.test\z/
    DNS.resolvers[route] = udp_resolver(alternate)

    DNS.query("search-host", [DNS::RecordType::A, DNS::RecordType::AAAA])
      .map(&.ip_address.address).should eq ["93.184.216.34"]
    queries.uniq.should eq ["search-host.first.test"]
    alternate.request_count.should eq 0
  ensure
    DNS.resolvers.delete(route) if route
    primary.try(&.close)
    alternate.try(&.close)
  end

  it "does not reuse an absolute answer after switching resolvers" do
    first = DNSStub.new
    second = DNSStub.new
    first.serve_udp do |query, _, _|
      dns_response(query, answers: [a_answer(query.questions.first.name, {192_u8, 0_u8, 2_u8, 1_u8})])
    end
    second.serve_udp do |query, _, _|
      dns_response(query, answers: [a_answer(query.questions.first.name, {192_u8, 0_u8, 2_u8, 2_u8})])
    end
    domain = "split-horizon.test."
    DNS.default_resolver = udp_resolver(first)
    DNS.query(domain, [DNS::RecordType::A]).first.ip_address.address.should eq "192.0.2.1"

    DNS.default_resolver = udp_resolver(second)
    DNS.query(domain, [DNS::RecordType::A]).first.ip_address.address.should eq "192.0.2.2"
    DNS.query(domain, [DNS::RecordType::A]).first.ip_address.address.should eq "192.0.2.2"
    second.request_count.should eq 1
  ensure
    first.try(&.close)
    second.try(&.close)
  end

  it "tries later suffixes after an empty answer and keeps the complete cached answer" do
    stub = DNSStub.new
    stub.serve_udp do |query, _, _|
      question = query.questions.first
      if question.name.ends_with?(".second.test")
        dns_response(query, answers: [a_answer(question.name), a_answer(question.name, {192_u8, 0_u8, 2_u8, 80_u8})])
      else
        dns_response(query)
      end
    end
    resolver = udp_resolver(stub)
    resolver.server_config.search = ["first.test", "second.test"]
    DNS.default_resolver = resolver

    expected = ["93.184.216.34", "192.0.2.80"]
    DNS.query("search-host", [DNS::RecordType::A]).map(&.ip_address.address).should eq expected
    stub.request_count.should eq 2
    DNS.query("search-host", [DNS::RecordType::A]).map(&.ip_address.address).should eq expected
    stub.request_count.should eq 3 # only the first, empty suffix is queried again
    DNS.query("search-host.second.test.", [DNS::RecordType::A]).map(&.ip_address.address).should eq expected
    stub.request_count.should eq 3
  ensure
    stub.try(&.close)
  end

  it "isolates search results from absolute lookups, changed suffixes, and other resolvers" do
    first = DNSStub.new
    second = DNSStub.new
    first.serve_udp do |query, _, _|
      name = query.questions.first.name
      octet = name.ends_with?(".first.test") ? 1_u8 : 2_u8
      dns_response(query, answers: [a_answer(name, {192_u8, 0_u8, 2_u8, octet})])
    end
    second.serve_udp do |query, _, _|
      dns_response(query, answers: [a_answer(query.questions.first.name, {192_u8, 0_u8, 2_u8, 3_u8})])
    end
    resolver = udp_resolver(first)
    resolver.server_config.search = ["first.test"]
    DNS.default_resolver = resolver
    DNS.query("search-host", [DNS::RecordType::A]).first.ip_address.address.should eq "192.0.2.1"
    DNS.query("search-host.", [DNS::RecordType::A]).first.ip_address.address.should eq "192.0.2.2"

    resolver.server_config.search = ["second.test"]
    DNS.query("search-host", [DNS::RecordType::A]).first.name.should eq "search-host.second.test"

    resolver = udp_resolver(second)
    resolver.server_config.search = ["first.test"]
    DNS.default_resolver = resolver
    DNS.query("search-host", [DNS::RecordType::A]).first.ip_address.address.should eq "192.0.2.3"
  ensure
    first.try(&.close)
    second.try(&.close)
  end
end
