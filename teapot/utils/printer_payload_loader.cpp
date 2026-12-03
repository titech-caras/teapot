// Teapot terminal-printer input bridge. The pinned printer and GTIRB DSOs
// remain unchanged. Only its public IR::load entry point is interposed.
#include <gtirb/gtirb.hpp>
#include <gtirb/Casting.hpp>
#include <gtirb/proto/Module.pb.h>
#include <dlfcn.h>
#include <array>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <algorithm>
#include <limits>
#include <google/protobuf/message.h>
#include <memory>
#include <vector>

namespace {
void exact(std::istream& in, char* out, uint64_t n) {
  while(n) { auto k=std::min<uint64_t>(n,1<<20); if(!in.read(out,k)) throw std::runtime_error("truncated printer payload");out+=k;n-=k; }
}
uint64_t number(std::istream& in) {
  std::array<unsigned char,8> b{};exact(in,reinterpret_cast<char*>(b.data()),8);
  uint64_t n=0;for(unsigned i=0;i<8;++i)n|=uint64_t(b[i])<<(i*8);return n;
}
gtirb::UUID uuid(std::istream& in) {gtirb::UUID u;std::array<unsigned char,16>b{};exact(in,reinterpret_cast<char*>(b.data()),16);std::copy(b.begin(),b.end(),u.begin());return u;}
// Symbol::fromProtobuf is private but exported by the pinned libgtirb. An
// explicit instantiation may name a private member, which yields its address.
using SymbolLoader=gtirb::ErrorOr<gtirb::Symbol*>(*)(gtirb::Context&,const gtirb::proto::Symbol&);
struct SymbolLoaderTag{friend SymbolLoader symbolLoader(SymbolLoaderTag);};
template<SymbolLoader F> struct ExposeSymbolLoader{friend SymbolLoader symbolLoader(SymbolLoaderTag){return F;}};
template struct ExposeSymbolLoader<&gtirb::Symbol::fromProtobuf>;
std::unique_ptr<google::protobuf::Message> pinned(const char* name) {
  // Construct using the already registered pinned descriptors. Linking a
  // second libgtirb_proto archive would register duplicate descriptors.
  auto* descriptor=google::protobuf::DescriptorPool::generated_pool()->FindMessageTypeByName(name);
  auto* prototype=descriptor?google::protobuf::MessageFactory::generated_factory()->GetPrototype(descriptor):nullptr;
  if(!prototype)throw std::runtime_error(std::string("pinned descriptor missing: ")+name);
  return std::unique_ptr<google::protobuf::Message>(prototype->New());
}
// Symbols streamed after the AuxData containers (GTIRBSY1), in the order the
// native loader would have inserted them. Blocks and proxies are loaded; the
// caller restores symbols before contents and AuxData, as the native loader
// creates them before anything restored here.
void restoreSymbols(gtirb::Context& ctx,gtirb::IR& ir,std::istream& in,uint64_t end) {
  auto owner=pinned("gtirb.proto.Symbol");auto* d=owner->GetDescriptor();auto* r=owner->GetReflection();
  auto* referentField=d->FindFieldByName("referent_uuid");
  auto modules=number(in);
  for(uint64_t i=0;i<modules;++i) {
    auto id=uuid(in);gtirb::Module* module=nullptr;
    for(auto& m:ir.modules())if(m.getUUID()==id)module=&m;
    if(!module || !module->symbols().empty())throw std::runtime_error("invalid payload symbol module");
    // Parse every record first, then create the symbols in one loop, as
    // Module::fromProtobuf does. Symbol addresses then follow the native
    // allocation pattern; the printer iterates symbols in pointer-hash order.
    std::vector<std::unique_ptr<google::protobuf::Message>> records(number(in));
    for(auto& record:records) {
      auto n=number(in);auto pos=in.tellg();
      if(pos<0 || n>end-uint64_t(pos))throw std::runtime_error("invalid symbol payload extent");
      std::string data(n,'\0');exact(in,data.data(),n);record.reset(owner->New());
      if(!record->ParseFromString(data))throw std::runtime_error("invalid symbol payload record");
    }
    for(auto& record:records) {
      auto loaded=symbolLoader(SymbolLoaderTag{})(ctx,*static_cast<gtirb::proto::Symbol*>(record.get()));
      if(!loaded)throw std::runtime_error("symbol payload record rejected by GTIRB");
      module->addSymbol(*loaded);
    }
    for(size_t j=0;j<records.size();++j)if(r->HasField(*records[j],referentField)) {
      auto want=r->GetString(*records[j],referentField);gtirb::UUID u;
      if(want.size()!=16)throw std::runtime_error("invalid payload symbol referent");
      std::copy(want.begin(),want.end(),u.begin());
      if(!gtirb::Node::getByUUID(ctx,u))throw std::runtime_error("unresolved payload symbol referent");
    }
  }
}
std::string text(std::istream& in) {
  auto n=number(in);if(n>(1<<20))throw std::runtime_error("invalid payload name/type");std::string s(n,'\0');exact(in,s.data(),n);return s;
}
void skip(std::istream& in,uint64_t n,uint64_t end) {
  auto pos=in.tellg();if(pos<0 || n>end-uint64_t(pos))throw std::runtime_error("invalid payload extent");
  in.seekg(n,std::ios::cur);
}
// Offset of the symbol section: the end of the AuxData containers.
uint64_t symbolSection(std::istream& in,uint64_t end) {
  in.seekg(8);
  for(auto count=number(in);count;--count){skip(in,16,end);skip(in,number(in),end);}
  for(auto containers=number(in);containers;--containers) {
    skip(in,16,end);
    for(auto entries=number(in);entries;--entries)for(int field=0;field<3;++field)skip(in,number(in),end);
  }
  return in.tellg();
}
void restore(gtirb::Context& ctx,gtirb::IR& ir,const char* path) {
  std::ifstream in(path,std::ios::binary);char magic[8];exact(in,magic,8);
  if(std::string(magic,8)!="GTIRBPL1")throw std::runtime_error("invalid printer payload magic");
  in.seekg(0,std::ios::end);uint64_t end=in.tellg();
  auto symbols=symbolSection(in,end);
  if(symbols!=end) {
    exact(in,magic,8);if(std::string(magic,8)!="GTIRBSY1")throw std::runtime_error("trailing printer payload");
    restoreSymbols(ctx,ir,in,end);
    if(uint64_t(in.tellg())!=end)throw std::runtime_error("trailing printer payload");
  }
  in.seekg(8);
  auto count=number(in);
  for(uint64_t i=0;i<count;++i) {
    auto id=uuid(in);auto n=number(in);auto* bi=gtirb::casting::dyn_cast_or_null<gtirb::ByteInterval>(gtirb::Node::getByUUID(ctx,id));
    if(!bi || !bi->getSection() || bi->getInitializedSize()!=0 || n>bi->getSize())throw std::runtime_error("invalid payload interval/extent");
    bi->setInitializedSize(n);std::array<uint8_t,1<<20> buffer;auto dest=bi->bytes_begin<uint8_t>();
    while(n) {auto k=std::min<uint64_t>(n,buffer.size());exact(in,reinterpret_cast<char*>(buffer.data()),k);dest=std::copy(buffer.begin(),buffer.begin()+k,dest);n-=k;}
  }
  auto containers=number(in);
  for(uint64_t i=0;i<containers;++i) {
    auto id=uuid(in);gtirb::AuxDataContainer* target=nullptr;
    if(id==ir.getUUID())target=&ir;
    for(auto& m:ir.modules())if(m.getUUID()==id)target=&m;
    if(!target || !target->getAuxDataEmpty())throw std::runtime_error("invalid payload auxiliary container");
    auto owner=pinned("gtirb.proto.Module");auto* descriptor=owner->GetDescriptor();
    auto& aux=*static_cast<gtirb::proto::Module*>(owner.get());
    auto entries=number(in);
    for(uint64_t j=0;j<entries;++j) {
      auto name=text(in);auto type=text(in);auto n=number(in);
      auto pos=in.tellg();
      if(pos<0 || n>end-uint64_t(pos) || n>std::numeric_limits<size_t>::max())throw std::runtime_error("invalid auxiliary payload extent");
      auto* entry=owner->GetReflection()->AddMessage(owner.get(),descriptor->FindFieldByName("aux_data"));
      auto* ed=entry->GetDescriptor();auto* er=entry->GetReflection();er->SetString(entry,ed->FindFieldByName("key"),name);
      auto* value=er->MutableMessage(entry,ed->FindFieldByName("value"));auto* vd=value->GetDescriptor();auto* vr=value->GetReflection();
      vr->SetString(value,vd->FindFieldByName("type_name"),type);std::string data(n,'\0');exact(in,data.data(),n);vr->SetString(value,vd->FindFieldByName("data"),std::move(data));
    }
    // Public container API; no large protobuf message is serialized or parsed.
    target->fromProtobuf(aux);
  }
  if(uint64_t(in.tellg())!=symbols)throw std::runtime_error("trailing printer payload");
}
}
namespace gtirb {
ErrorOr<IR*> IR::load(Context& ctx,std::istream& in) {
  using Loader=ErrorOr<IR*>(*)(Context&,std::istream&);
  auto load=reinterpret_cast<Loader>(dlsym(RTLD_NEXT,"_ZN5gtirb2IR4loadERNS_7ContextERSi"));
  if(!load) {std::cerr<<"Teapot printer payload: pinned GTIRB loader ABI absent\n";std::exit(1);}
  auto result=load(ctx,in);
  if(result && std::getenv("TEAPOT_PRINTER_PAYLOAD")) {
    try {restore(ctx,**result,std::getenv("TEAPOT_PRINTER_PAYLOAD"));}
    catch(const std::exception& e){std::cerr<<"Teapot printer payload: "<<e.what()<<'\n';std::exit(1);}
  }
  return result;
}
}
