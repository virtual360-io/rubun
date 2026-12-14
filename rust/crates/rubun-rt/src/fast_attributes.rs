#![allow(static_mut_refs)]
use crate::core_rt::*;
use crate::fast_rails::{current_unbound_method, rails_version_814, stock_method};
use crate::ruby_ffi::*;
use libc::c_void;
use std::ptr;

struct AttributeMethods {
    mutable: ID,
    dup: ID,
    owner: ID,
    attr_type: ID,
    attr_value: ID,
    initialize_dup: ID,
    owners: [VALUE; 3],
    methods: [VALUE; 3],
}

static mut METHODS: Option<AttributeMethods> = None;

// The type predicate is constant for the standard immutable, string and value
// implementations. Cache method resolution only. Custom types run their own
// predicate on every call, including types whose answer depends on the value.
#[derive(Clone, Copy)]
struct Mutability {
    class: VALUE,
    epoch: u64,
    value: VALUE,
}

static mut MUTABILITY: [Mutability; 64] = [Mutability {
    class: QNIL,
    epoch: 0,
    value: QUNDEF,
}; 64];

#[cold]
unsafe fn classify(klass: VALUE) -> VALUE {
    let ids = METHODS.as_ref().unwrap();
    if !rubun_is_permanent_class(klass) || rb_method_boundp(klass, ids.mutable, 1) == 0 {
        return QUNDEF;
    }
    let epoch = rubun_epoch_for_id(ids.mutable);
    let method = current_unbound_method(klass, ids.mutable);
    let owner = rb_funcallv(method, ids.owner, 0, ptr::null());
    let mut value = QUNDEF;
    for (i, candidate) in ids.owners.iter().enumerate() {
        if owner == *candidate
            && rtest(rb_equal(
                current_unbound_method(owner, ids.mutable),
                ids.methods[i],
            ))
        {
            value = if i == 0 { QFALSE } else { QTRUE };
            break;
        }
    }
    let pos = (klass as usize >> 5) % MUTABILITY.len();
    MUTABILITY[pos] = Mutability {
        class: klass,
        epoch,
        value,
    };
    value
}

unsafe extern "C" fn dup_or_share(attr: VALUE) -> VALUE {
    let ids = METHODS.as_ref().unwrap();
    let ty = rb_ivar_get(attr, ids.attr_type);
    let klass = rb_class_of(ty);
    let entry = &MUTABILITY[(klass as usize >> 5) % MUTABILITY.len()];
    let mut mutable = if entry.class == klass && entry.epoch == rubun_epoch_for_id(ids.mutable) {
        entry.value
    } else {
        classify(klass)
    };
    if mutable == QUNDEF {
        mutable = rb_funcallv_public(ty, ids.mutable, 0, ptr::null());
    }
    if rtest(mutable) {
        rb_funcallv(attr, ids.dup, 0, ptr::null())
    } else {
        attr
    }
}

unsafe extern "C" fn initialize_dup(attr: VALUE, other: VALUE) -> VALUE {
    let ids = METHODS.as_ref().unwrap();
    if nil_p(rb_ivar_get(attr, ids.attr_value)) {
        QNIL
    } else {
        rb_funcallv(attr, ids.initialize_dup, 1, &other)
    }
}

#[cold]
pub(crate) unsafe fn install() {
    if rubun_yjit_active || METHODS.is_some() {
        return;
    }
    let get = crate::patch_rt::rubun_lookup_const_path;
    let model = get(c"ActiveModel".as_ptr());
    if nil_p(model) || !rails_version_814(model) { return; }
    let attr = get(c"ActiveModel::Attribute".as_ptr());
    let owners = [
        get(c"ActiveModel::Type::Helpers::Immutable".as_ptr()),
        get(c"ActiveModel::Type::String".as_ptr()),
        get(c"ActiveModel::Type::Value".as_ptr()),
    ];
    if nil_p(attr) || owners.iter().any(|&v| nil_p(v)) {
        return;
    }
    let mutable = rb_intern(c"mutable?".as_ptr());
    let copy = rb_intern(c"dup_or_share".as_ptr());
    let init = rb_intern(c"initialize_dup".as_ptr());
    let paths = [
        b"/active_model/type/helpers/immutable.rb".as_slice(),
        b"/active_model/type/string.rb",
        b"/active_model/type/value.rb",
    ];
    if !stock_method(attr, copy, b"/active_model/attribute.rb")
        || !stock_method(attr, init, b"/active_model/attribute.rb")
        || !owners
            .into_iter()
            .zip(paths)
            .all(|(owner, file)| stock_method(owner, mutable, file))
    {
        return;
    }
    let original = rb_intern(c"_rubun_original_attribute_initialize_dup".as_ptr());
    rubun_aot_id_add(mutable);
    METHODS = Some(AttributeMethods {
        mutable,
        dup: rb_intern(c"dup".as_ptr()),
        owner: rb_intern(c"owner".as_ptr()),
        attr_type: rb_intern(c"@type".as_ptr()),
        attr_value: rb_intern(c"@value".as_ptr()),
        initialize_dup: original,
        methods: owners.map(|k| current_unbound_method(k, mutable)),
        owners,
    });
    let ids = METHODS.as_mut().unwrap();
    for v in ids.owners.iter_mut().chain(ids.methods.iter_mut()) {
        rubun_pin_static(v);
    }
    for entry in &mut MUTABILITY {
        rubun_pin_static(ptr::addr_of_mut!(entry.class));
    }
    let prev = rubun_installing;
    rubun_installing = 1;
    rubun_alias_once(attr, original, init);
    rb_define_method(
        attr,
        c"dup_or_share".as_ptr(),
        dup_or_share as *const c_void,
        0,
    );
    rb_define_private_method(
        attr,
        c"initialize_dup".as_ptr(),
        initialize_dup as *const c_void,
        1,
    );
    rubun_installing = prev;
}

static mut PATTERN_FORMAT: ID = 0;
static mut PATTERN_MOD: ID = 0;
static mut PATTERN_TO_ARY: ID = 0;
static mut PATTERN_MISSING: ID = 0;
static mut PATTERN_RESPOND_MISSING: ID = 0;

unsafe extern "C" fn pattern_name(pattern: VALUE, name: VALUE) -> VALUE {
    let format = rb_ivar_get(pattern, PATTERN_FORMAT);
    if exact_str_p(format)
        && (exact_str_p(name) || symbol_p(name))
        && rb_method_basic_definition_p(rb_cString, PATTERN_MOD) != 0
        && rb_method_basic_definition_p(rb_class_of(name), rubun_id_to_s) != 0
        && rb_method_boundp(rb_class_of(name), PATTERN_TO_ARY, 0) == 0
        && rb_method_basic_definition_p(rb_class_of(name), PATTERN_MISSING) != 0
        && rb_method_basic_definition_p(rb_class_of(name), PATTERN_RESPOND_MISSING) != 0
        && rb_method_basic_definition_p(rb_class_of(name), rubun_id_respond_to_p) != 0
    {
        let value = if symbol_p(name) {
            rb_sym2str(name)
        } else {
            name
        };
        let enc = string_encoding_index(format);
        let arg_enc = string_encoding_index(value);
        if (enc == rb_utf8_encindex()
            || enc == rb_usascii_encindex()
            || enc == rb_ascii8bit_encindex())
            && (arg_enc == rb_utf8_encindex()
                || arg_enc == rb_usascii_encindex()
                || arg_enc == rb_ascii8bit_encindex())
        {
            let fmt = std::slice::from_raw_parts(rstring_ptr(format), rstring_len(format) as usize);
            let arg = std::slice::from_raw_parts(rstring_ptr(value), rstring_len(value) as usize);
            if fmt.len() + arg.len() <= 256 && fmt.is_ascii() && arg.is_ascii() {
                if let Some(at) = fmt.iter().position(|&b| b == b'%') {
                    if fmt.get(at + 1) == Some(&b's') && !fmt[at + 2..].contains(&b'%') {
                        let mut buf = [0; 256];
                        let len = fmt.len() + arg.len() - 2;
                        buf[..at].copy_from_slice(&fmt[..at]);
                        buf[at..at + arg.len()].copy_from_slice(arg);
                        buf[at + arg.len()..len].copy_from_slice(&fmt[at + 2..]);
                        return rb_enc_str_new(
                            buf.as_ptr().cast(),
                            len as _,
                            rb_enc_from_index(enc),
                        );
                    }
                }
            }
        }
    }
    rb_funcallv_public(format, PATTERN_MOD, 1, &name)
}

#[cold]
pub(crate) unsafe fn install_pattern() {
    if rubun_yjit_active || PATTERN_FORMAT != 0 {
        return;
    }
    let get = crate::patch_rt::rubun_lookup_const_path;
    let model = get(c"ActiveModel".as_ptr());
    if nil_p(model) || !rails_version_814(model) {
        return;
    }
    let pattern =
        get(c"ActiveModel::AttributeMethods::ClassMethods::AttributeMethodPattern".as_ptr());
    if nil_p(pattern)
        || !stock_method(
            pattern,
            rb_intern(c"method_name".as_ptr()),
            b"/active_model/attribute_methods.rb",
        )
    {
        return;
    }
    PATTERN_FORMAT = rb_intern(c"@method_name".as_ptr());
    PATTERN_MOD = rb_intern(c"%".as_ptr());
    PATTERN_TO_ARY = rb_intern(c"to_ary".as_ptr());
    PATTERN_MISSING = rb_intern(c"method_missing".as_ptr());
    PATTERN_RESPOND_MISSING = rb_intern(c"respond_to_missing?".as_ptr());
    let prev = rubun_installing;
    rubun_installing = 1;
    rb_define_method(
        pattern,
        c"method_name".as_ptr(),
        pattern_name as *const c_void,
        1,
    );
    rubun_installing = prev;
}

struct ReflectionIds {
    original: ID,
    public_or_protected: ID,
    private: ID,
}

static mut REFLECTION: Option<ReflectionIds> = None;

// Rails checks public/protected and private visibility separately. A failed
// lookup can walk a model's entire ancestor chain twice for every generated
// attribute name. The VM can check all three visibilities in one lookup.
unsafe extern "C" fn method_defined_within(argc: libc::c_int, argv: *mut VALUE, model: VALUE) -> VALUE {
    let ids = REFLECTION.as_ref().unwrap();
    if argc == 3 && rb_keyword_given_p() == 0 {
        let mut name = *argv;
        let child = *argv.add(1);
        if (exact_str_p(name) || symbol_p(name))
            && (rb_type_p(child, RUBY_T_CLASS) || rb_type_p(child, RUBY_T_MODULE))
        {
            let meta = rb_class_of(child);
            if rb_method_basic_definition_p(meta, ids.public_or_protected) != 0
                && rb_method_basic_definition_p(meta, ids.private) != 0
            {
                let id = rb_check_id(&mut name);
                if id == 0 || rb_method_boundp(child, id, 0) == 0 {
                    return QFALSE;
                }
            }
        }
    }
    rb_funcall_passing_block_kw(model, ids.original, argc, argv, rb_pass_called_keywords())
}

#[cold]
pub(crate) unsafe fn install_reflection() {
    if rubun_yjit_active || REFLECTION.is_some() { return; }
    let get = crate::patch_rt::rubun_lookup_const_path;
    let ar = get(c"ActiveRecord".as_ptr());
    let owner = get(c"ActiveRecord::AttributeMethods::ClassMethods".as_ptr());
    let name = c"method_defined_within?";
    if nil_p(ar) || nil_p(owner) || !rails_version_814(ar)
        || !stock_method(owner, rb_intern(name.as_ptr()), b"/active_record/attribute_methods.rb")
    { return; }
    let original = rb_intern(c"_rubun_original_method_defined_within".as_ptr());
    REFLECTION = Some(ReflectionIds {
        original,
        public_or_protected: rb_intern(c"method_defined?".as_ptr()),
        private: rb_intern(c"private_method_defined?".as_ptr()),
    });
    let prev = rubun_installing;
    rubun_installing = 1;
    rubun_alias_once(owner, original, rb_intern(name.as_ptr()));
    rb_define_method(owner, name.as_ptr(), method_defined_within as *const c_void, -1);
    rubun_installing = prev;
}
