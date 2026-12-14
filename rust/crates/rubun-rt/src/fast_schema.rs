#![allow(static_mut_refs)]
use crate::core_rt::*;
use crate::fast_rails::{current_unbound_method, stock_method};
use crate::ruby_ffi::*;
use libc::{c_int, c_long, c_void};
use std::ptr;

// JsonSchema::Schema#pointer recursively builds and freezes every prefix. Build
// the final UTF-8 string in one allocation when the whole chain uses the gem's
// accessors. A bounded stack also sends cycles and deep chains back to Ruby.
struct SchemaPointer {
    klass: VALUE,
    original: ID,
    ids: [ID; 3],
    methods: [VALUE; 3],
    plus: ID,
    freeze: ID,
    parent: ID,
    fragment: ID,
    epoch: u64,
    stock: bool,
}

static mut SCHEMA_POINTER: Option<SchemaPointer> = None;

unsafe fn schema_pointer_is_stock() -> bool {
    let state = SCHEMA_POINTER.as_ref().unwrap();
    let epoch = state
        .ids
        .iter()
        .chain([&state.plus, &state.freeze])
        .fold(0u64, |e, &id| e.wrapping_add(rubun_epoch_for_id(id)));
    if epoch == state.epoch {
        return state.stock;
    }
    let stock = state
        .ids
        .iter()
        .zip(&state.methods)
        .all(|(&id, &method)| rtest(rb_equal(current_unbound_method(state.klass, id), method)))
        && rb_method_boundp(state.klass, state.ids[2], 1) != 0
        && rb_method_basic_definition_p(rb_cString, state.plus) != 0
        && rb_method_basic_definition_p(rb_cString, state.freeze) != 0;
    let state = SCHEMA_POINTER.as_mut().unwrap();
    state.epoch = epoch;
    state.stock = stock;
    stock
}

unsafe extern "C" fn schema_pointer(schema: VALUE) -> VALUE {
    let stock = schema_pointer_is_stock();
    let state = SCHEMA_POINTER.as_ref().unwrap();
    if stock {
        let mut segments = [QNIL; 32];
        let mut size: isize = 0;
        let mut node = schema;
        for depth in 0..segments.len() {
            if special_const_p(node) || rbasic_class(node) != state.klass {
                break;
            }
            let parent = rb_ivar_get(node, state.parent);
            let part = rb_ivar_get(node, state.fragment);
            if depth == 0 && !rtest(parent) {
                return part;
            }
            if !exact_str_p(part) || string_encoding_index(part) != rb_utf8_encindex() {
                break;
            }
            let Some(total) = size
                .checked_add(rstring_len(part))
                .and_then(|n| n.checked_add((depth != 0) as isize))
            else {
                break;
            };
            size = total;
            segments[depth] = part;
            if !rtest(parent) {
                let output = rb_utf8_str_new(ptr::null(), size as c_long);
                let mut dest = rstring_ptr_mut(output);
                for i in (0..=depth).rev() {
                    if i != depth {
                        *dest = b'/';
                        dest = dest.add(1);
                    }
                    let segment = segments[i];
                    let len = rstring_len(segment) as usize;
                    ptr::copy_nonoverlapping(rstring_ptr(segment), dest, len);
                    dest = dest.add(len);
                }
                return rb_obj_freeze(output);
            }
            node = parent;
        }
    }
    rb_funcallv(schema, state.original, 0, ptr::null())
}

#[cold]
pub(crate) unsafe fn install() {
    if rubun_yjit_active || SCHEMA_POINTER.is_some() {
        return;
    }
    let klass = crate::patch_rt::rubun_lookup_const_path(c"JsonSchema::Schema".as_ptr());
    if nil_p(klass) {
        return;
    }
    install_schema_attributes(klass);
    let ids = [
        rb_intern(c"parent".as_ptr()),
        rb_intern(c"fragment".as_ptr()),
        rb_intern(c"pointer".as_ptr()),
    ];
    if !stock_method(klass, ids[0], b"/json_schema-0.21.0/lib/json_schema/attributes.rb")
        || !stock_method(klass, ids[1], b"/json_schema-0.21.0/lib/json_schema/schema.rb")
        || !stock_method(klass, ids[2], b"/json_schema-0.21.0/lib/json_schema/schema.rb")
    {
        return;
    }
    let original = rb_intern(c"_rubun_original_schema_pointer".as_ptr());
    let plus = rb_intern(c"+".as_ptr());
    let freeze = rb_intern(c"freeze".as_ptr());
    for mid in ids.into_iter().chain([plus, freeze]) {
        rubun_aot_id_add(mid);
    }
    let prev = rubun_installing;
    rubun_installing = 1;
    rubun_alias_once(klass, original, ids[2]);
    rb_define_method(
        klass,
        c"pointer".as_ptr(),
        schema_pointer as *const c_void,
        0,
    );
    rubun_installing = prev;
    SCHEMA_POINTER = Some(SchemaPointer {
        klass,
        original,
        ids,
        methods: ids.map(|id| current_unbound_method(klass, id)),
        plus,
        freeze,
        parent: rb_intern(c"@parent".as_ptr()),
        fragment: rb_intern(c"@fragment".as_ptr()),
        epoch: u64::MAX,
        stock: false,
    });
    let state = SCHEMA_POINTER.as_mut().unwrap();
    rubun_pin_static(ptr::addr_of_mut!(state.klass));
    for method in &mut state.methods {
        rubun_pin_static(method);
    }
}

// The gem initializes/copies all registered ivars for every schema node. Use
// CRuby's ivar API for valid symbols while retaining the live registration hash.
struct SchemaAttributes {
    klass: VALUE,
    reader: VALUE,
    original: [ID; 2],
    class: ID,
    reader_id: ID,
    table: ID,
    get: ID,
    set: ID,
    epoch: u64,
    stock: bool,
}

static mut SCHEMA_ATTRS: Option<SchemaAttributes> = None;

#[derive(Copy, Clone)]
struct CopyAttrs {
    dest: VALUE,
    source: Option<VALUE>,
    dynamic: bool,
}

unsafe extern "C" fn copy_schema_ivar(key: VALUE, _: VALUE, data: VALUE) -> c_int {
    let ctx = &mut *(data as *mut CopyAttrs);
    let state = SCHEMA_ATTRS.as_ref().unwrap();
    if !ctx.dynamic && symbol_p(key) {
        let id = sym2id(key);
        if rb_is_instance_id(id) != 0 {
            let value = ctx.source.map_or(QNIL, |source| rb_ivar_get(source, id));
            rb_ivar_set(ctx.dest, id, value);
            return ST_CONTINUE;
        }
    }
    // An unusual key may call #to_str or redefine the reflection methods.
    ctx.dynamic = true;
    let value = ctx.source.map_or(QNIL, |source| {
        rb_funcallv_public(source, state.get, 1, &key)
    });
    let args = [key, value];
    rb_funcallv(ctx.dest, state.set, 2, args.as_ptr());
    ST_CONTINUE
}

unsafe fn schema_attribute_table(dest: VALUE, source: Option<VALUE>) -> VALUE {
    let state = SCHEMA_ATTRS.as_ref().unwrap();
    if special_const_p(dest)
        || rbasic_class(dest) != state.klass
        || source.is_some_and(|v| special_const_p(v) || rbasic_class(v) != state.klass)
    {
        return QNIL;
    }
    let epoch = [
        state.reader_id,
        state.class,
        state.get,
        state.set,
        rubun_id_each,
    ]
    .into_iter()
    .fold(0u64, |sum, id| sum.wrapping_add(rubun_epoch_for_id(id)));
    if state.epoch != epoch {
        let reader = current_unbound_method(rb_class_of(state.klass), state.reader_id);
        let stock = rtest(rb_equal(reader, state.reader))
            && rb_method_boundp(rb_class_of(state.klass), state.reader_id, 1) != 0
            && rb_method_basic_definition_p(state.klass, state.class) != 0
            && rb_method_basic_definition_p(state.klass, state.get) != 0
            && rb_method_basic_definition_p(state.klass, state.set) != 0
            && rb_method_basic_definition_p(rb_cHash, rubun_id_each) != 0;
        let state = SCHEMA_ATTRS.as_mut().unwrap();
        state.stock = stock;
        state.epoch = epoch;
    }
    let state = SCHEMA_ATTRS.as_ref().unwrap();
    if !state.stock {
        return QNIL;
    }
    let table = rb_ivar_get(state.klass, state.table);
    if exact_hash_p(table) {
        table
    } else {
        QNIL
    }
}

unsafe fn copy_schema_attrs(dest: VALUE, source: Option<VALUE>) -> VALUE {
    let table = schema_attribute_table(dest, source);
    if nil_p(table) {
        let original = SCHEMA_ATTRS.as_ref().unwrap().original;
        return match source {
            Some(value) => rb_funcallv(dest, original[1], 1, &value),
            None => rb_funcallv(dest, original[0], 0, ptr::null()),
        };
    }
    let mut ctx = CopyAttrs {
        dest,
        source,
        dynamic: false,
    };
    rb_hash_foreach(table, copy_schema_ivar, &mut ctx as *mut CopyAttrs as VALUE);
    table
}

unsafe extern "C" fn schema_initialize_attrs(dest: VALUE) -> VALUE {
    copy_schema_attrs(dest, None)
}
unsafe extern "C" fn schema_copy_from(dest: VALUE, source: VALUE) -> VALUE {
    copy_schema_attrs(dest, Some(source))
}

#[cold]
unsafe fn install_schema_attributes(klass: VALUE) {
    if SCHEMA_ATTRS.is_some() {
        return;
    }
    let module = crate::patch_rt::rubun_lookup_const_path(c"JsonSchema::Attributes".as_ptr());
    let cm =
        crate::patch_rt::rubun_lookup_const_path(c"JsonSchema::Attributes::ClassMethods".as_ptr());
    let reader_id = rb_intern(c"copyable_attrs".as_ptr());
    let methods = [
        rb_intern(c"initialize_attrs".as_ptr()),
        rb_intern(c"copy_from".as_ptr()),
    ];
    let file = b"/json_schema-0.21.0/lib/json_schema/attributes.rb";
    if nil_p(module)
        || nil_p(cm)
        || !stock_method(cm, reader_id, file)
        || !methods.iter().all(|&id| stock_method(module, id, file))
    {
        return;
    }
    let reader = current_unbound_method(rb_class_of(klass), reader_id);
    if nil_p(reader) || rb_funcallv(reader, rb_intern(c"owner".as_ptr()), 0, ptr::null()) != cm {
        return;
    }
    let original = [
        rb_intern(c"_rubun_original_schema_init_attrs".as_ptr()),
        rb_intern(c"_rubun_original_schema_copy_from".as_ptr()),
    ];
    let class = rb_intern(c"class".as_ptr());
    let get = rb_intern(c"instance_variable_get".as_ptr());
    let set = rb_intern(c"instance_variable_set".as_ptr());
    for mid in [class, reader_id, get, set, rubun_id_each] {
        rubun_aot_id_add(mid);
    }
    SCHEMA_ATTRS = Some(SchemaAttributes {
        klass,
        reader,
        original,
        class,
        reader_id,
        table: rb_intern(c"@copyable_attrs".as_ptr()),
        get,
        set,
        epoch: u64::MAX,
        stock: false,
    });
    let state = SCHEMA_ATTRS.as_mut().unwrap();
    rubun_pin_static(ptr::addr_of_mut!(state.klass));
    rubun_pin_static(ptr::addr_of_mut!(state.reader));
    let prev = rubun_installing;
    rubun_installing = 1;
    rubun_alias_once(module, original[0], methods[0]);
    rb_define_method(
        module,
        c"initialize_attrs".as_ptr(),
        schema_initialize_attrs as *const c_void,
        0,
    );
    rubun_alias_once(module, original[1], methods[1]);
    rb_define_method(
        module,
        c"copy_from".as_ptr(),
        schema_copy_from as *const c_void,
        1,
    );
    rubun_installing = prev;
}
